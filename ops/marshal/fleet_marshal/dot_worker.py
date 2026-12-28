"""The macOS endpoint's bounded Dot send and history lookup."""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from urllib.parse import quote, urlencode


HOST = "chatgpt.com"
BASE_PATH = "/backend-api"
DOT_WIRE_VERSION = 2
MISSING_LOGIN = "вход ChatGPT на Pro отсутствует"
DOT_EXPIRED_LOGIN = "вход ChatGPT на Pro устарел — запусти codex на Pro, чтобы обновить вход"
DOT_REFERENCE_MODE = "справка без одобрения владельца — только ответь, ничего не делай"
DOT_APPROVED_MODE = "одобрено владельцем"
DOT_REPOSITORY_CASE = "Имя репозитория в запросе Dot должно быть в нижнем регистре"
PROTOCOL_ERROR = "канал изменился — интерфейс ChatGPT не ответил ожидаемо"
OPERATION_SECONDS = 20
HTTP_SECONDS = 5
DOT_SEND_SECONDS = 60
CONNECT_DNS = "ошибка DNS"
CONNECT_REFUSED = "соединение отклонено"
CONNECT_TLS = "ошибка TLS"
CONNECT_TIMEOUT = "истекло время подключения"
CONNECT_FAILED = "не удалось подключиться к ChatGPT"
ROOM_LOOKUP_FAILED = "не удалось получить комнату Dot"
UNSENT_PREFIX = "Сообщение Dot не отправлено: "
UNSENT_ERRORS = frozenset(
    UNSENT_PREFIX + reason for reason in (
        CONNECT_DNS, CONNECT_REFUSED, CONNECT_TLS, CONNECT_TIMEOUT, CONNECT_FAILED,
        ROOM_LOOKUP_FAILED,
    )
)
MAX_HTTP_BYTES = 2 * 1024 * 1024
MAX_PAYLOAD = 32768
MAX_RECORD_BYTES = 96 * 1024
PAGE_SIZE = 20
MAX_PAGES = 4
AUTH_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
SERVER_ID = re.compile(r"[!-~]{1,1024}")
TASK_ID = re.compile(r"task-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SHA = re.compile(r"[0-9a-f]{64}")
INVISIBLE_PRINTABLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164"
    "\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)
RESERVED_LINE = re.compile(
    r"^[\s>│|*\x60_~+#\-]*(?:\d+[.)]\s+)?[\[【〔〖]+\s*"
    r"(?:маршал|конец\s+сообщения\s+от\s+маршала)"
)


class DotError(Exception):
    """Only constructed with a fixed user-facing message."""


class Retry(Exception):
    """Transient or ambiguous network outcome."""


class BeforeWrite(Retry):
    """A failure while establishing a connection, before any HTTP bytes."""


class OperationTimeout(Retry):
    """The process-wide deadline expired."""


class Rejected(DotError):
    """Failure that rules out a write during the current request."""


def end_signature(task_id):
    return f"[конец сообщения от Маршала · {task_id}]"


def validate_message(text):
    if not isinstance(text, str) or len(text) > 4000:
        raise DotError("Сообщение Dot должно содержать от 1 до 4000 символов")
    for character in text:
        if character != "\n" and (not character.isprintable() or INVISIBLE_PRINTABLE.fullmatch(character)):
            raise DotError(f"Сообщение Dot содержит недопустимый невидимый символ U+{ord(character):04X}")
    if not text.strip():
        raise DotError("Сообщение Dot должно содержать от 1 до 4000 символов")
    if any(RESERVED_LINE.match(unicodedata.normalize("NFKC", line).casefold())
           for line in text.split("\n")):
        raise DotError("Тело сообщения Dot имитирует служебную рамку Маршала")


def identifier(value):
    if not isinstance(value, str) or not SERVER_ID.fullmatch(value):
        raise DotError(PROTOCOL_ERROR)
    return value


def object_value(value):
    if not isinstance(value, dict):
        raise DotError(PROTOCOL_ERROR)
    return value


def created_at(value):
    if not isinstance(value, str) or len(value) > 64:
        raise DotError(PROTOCOL_ERROR)
    try:
        instant = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is not None:
            return instant
    except ValueError:
        pass
    raise DotError(PROTOCOL_ERROR)


def read_auth(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(64 * 1024 + 1)
        if len(raw) > 64 * 1024:
            raise ValueError
        auth = json.loads(raw)
        if auth["auth_mode"] != "chatgpt":
            raise ValueError
        tokens = auth["tokens"]
        token, account = tokens["access_token"], tokens["account_id"]
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,16384}", token):
            raise ValueError
        if not isinstance(account, str) or not AUTH_ACCOUNT_ID.fullmatch(account):
            raise ValueError
        secrets = tuple(value for value in (
            token, tokens.get("refresh_token"), tokens.get("id_token"), auth.get("OPENAI_API_KEY")
        ) if isinstance(value, str) and value)
        return token, account, secrets
    except (OSError, ValueError, KeyError, TypeError):
        raise Rejected(MISSING_LOGIN) from None


def contains_secret(value, secrets):
    if isinstance(value, str):
        return any(secret in value for secret in secrets)
    if isinstance(value, list):
        return any(contains_secret(item, secrets) for item in value)
    if isinstance(value, dict):
        return any(contains_secret(key, secrets) or contains_secret(item, secrets)
                   for key, item in value.items())
    return False


def codex_version(binary):
    raw = subprocess.run([binary, "--version"], capture_output=True, check=True, timeout=3).stdout
    match = re.fullmatch(rb"codex-cli ([0-9][A-Za-z0-9.+-]{0,63})\s*", raw)
    if not match:
        raise DotError(PROTOCOL_ERROR)
    return match[1].decode("ascii")


class Client:
    def __init__(self, auth_path, version):
        self.auth_path = auth_path
        self.version = version

    def request(self, method, path, *, body=None, account_digest=None, before_request=None):
        token, account, secrets = read_auth(self.auth_path)
        digest = hashlib.sha256(account.encode("ascii")).hexdigest()
        if account_digest is not None and digest != account_digest:
            raise Rejected(MISSING_LOGIN)
        if contains_secret(body, secrets):
            raise Rejected("сообщение Dot содержит данные входа ChatGPT")
        headers = {
            "Authorization": f"Bearer {token}",
            "chatgpt-account-id": account,
            "User-Agent": f"codex_cli_rs/{self.version}",
            "originator": "codex_cli_rs",
            "Accept": "application/json",
        }
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body, ensure_ascii=True).encode("ascii")
        try:
            # A direct TLS connection to one fixed host avoids forwarding
            # credentials through redirects, environment proxies or subprocesses.
            connection = http.client.HTTPSConnection(HOST, timeout=HTTP_SECONDS)
            try:
                # Connect separately so an error in request() or getresponse()
                # can never be mistaken for a failed TCP/TLS handshake.
                try:
                    connection.connect()
                except socket.gaierror:
                    raise BeforeWrite(CONNECT_DNS) from None
                except ConnectionRefusedError:
                    raise BeforeWrite(CONNECT_REFUSED) from None
                except ssl.SSLError:
                    raise BeforeWrite(CONNECT_TLS) from None
                except (TimeoutError, OperationTimeout):
                    raise BeforeWrite(CONNECT_TIMEOUT) from None
                except (OSError, http.client.HTTPException):
                    raise BeforeWrite(CONNECT_FAILED) from None
                if before_request is not None:
                    before_request()
                connection.request(method, BASE_PATH + path, body=payload, headers=headers)
                response = connection.getresponse()
                status = response.status
                if status in {403, 404, 410}:
                    raise Rejected(f"Dot недоступен ({status})")
                if status == 401:
                    raise Rejected(DOT_EXPIRED_LOGIN)
                if status in {408, 409, 425, 429} or status >= 500:
                    raise Retry()
                if not 200 <= status < 300:
                    raise DotError(PROTOCOL_ERROR)
                data = response.read(MAX_HTTP_BYTES + 1)
            finally:
                connection.close()
        except (OSError, http.client.HTTPException):
            raise Retry() from None
        if len(data) > MAX_HTTP_BYTES:
            raise DotError(PROTOCOL_ERROR)
        try:
            value = object_value(json.loads(data))
            if contains_secret(value, secrets):
                raise DotError(PROTOCOL_ERROR)
        except (ValueError, RecursionError):
            raise DotError(PROTOCOL_ERROR) from None
        return value, digest

    def primary(self):
        value, digest = self.request("GET", "/tbo/primary")
        profile = object_value(value.get("profile"))
        if profile.get("scope", "personal") != "personal":
            raise DotError(PROTOCOL_ERROR)
        return identifier(profile.get("messaging_room_id")), digest

    def messages(self, method, record, *, body=None, after=None, before_request=None):
        room = quote(identifier(record["room"]), safe="")
        # quote() leaves dots unescaped, including whole path segments.
        if room in {".", ".."}:
            room = room.replace(".", "%2E")
        path = f"/messaging/rooms/{room}/messages"
        if method == "GET":
            query = {"limit": PAGE_SIZE}
            if after is not None:
                query["after"] = after
            path += "?" + urlencode(query)
        value, _ = self.request(method, path, body=body, account_digest=record["account_digest"],
                                before_request=before_request)
        return value


def page_items(page):
    items = page.get("items")
    if not isinstance(items, list) or len(items) > PAGE_SIZE:
        raise DotError(PROTOCOL_ERROR)
    return [object_value(item) for item in items]


def next_cursor(page, items, seen):
    cursor = page.get("next_cursor")
    if "next_cursor" not in page and len(items) == PAGE_SIZE:
        # Preserve the wire order when deriving a cursor. The endpoint can
        # return either ascending or descending pages.
        cursor = identifier(items[-1].get("id"))
    if cursor is not None:
        if not isinstance(cursor, str) or not cursor or len(cursor) > 2048 or cursor in seen:
            raise DotError(PROTOCOL_ERROR)
        seen.add(cursor)
    return cursor


def send_payload(payload, task):
    try:
        value = json.loads(payload)
        if not isinstance(value, dict) or set(value) != {"text", "reply_to"}:
            raise ValueError
        text, reply_to = value["text"], value["reply_to"]
        signature, opening_separator, content = text.partition("\n")
        message, closing_separator, footer = content.rpartition("\n")
        modes = "|".join(map(re.escape, (DOT_REFERENCE_MODE, DOT_APPROVED_MODE)))
        expected = (rf"\[Маршал · (?:{modes}) · (?P<repo>[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}})"
                    rf" · [0-9a-f]{{8}} · {task}\]")
        frame = re.fullmatch(expected, signature)
        if (not opening_separator or not closing_separator or frame is None
                or footer != end_signature(task)):
            raise ValueError
        if reply_to is not None:
            identifier(reply_to)
    except (ValueError, AttributeError, DotError):
        raise DotError("некорректная служебная рамка запроса Dot") from None
    repo = frame.group("repo")
    if repo != repo.lower():
        raise DotError(DOT_REPOSITORY_CASE)
    validate_message(message)
    return text, reply_to


def save_record(path, record):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="ascii", delete=False) as stream:
        try:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(stream.name, path)
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(stream.name):
                os.unlink(stream.name)


def load_record(path, project, digest):
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > MAX_RECORD_BYTES:
        raise DotError(PROTOCOL_ERROR)
    value = object_value(json.loads(raw))
    if value.get("project") != project or value.get("payload_sha256") != digest:
        raise DotError("запрос Dot отличается от сохранённой отправки")
    return value


def own_message(message, request_id):
    if message.get("request_id") not in (None, request_id):
        raise DotError(PROTOCOL_ERROR)
    timestamp = message.get("created_at")
    created_at(timestamp)
    sent = {"id": identifier(message.get("id")), "created_at": timestamp}
    author = message.get("account_user_id")
    if author is not None:
        sent["account_user_id"] = identifier(author)
    return sent


def matches_own(item, record, request_id):
    actual_request = item.get("request_id")
    if actual_request is not None:
        return actual_request == request_id
    content = item.get("content")
    text = content.get("text") if isinstance(content, dict) else None
    if not isinstance(text, str):
        return False
    try:
        if "text_sha256" in record:
            return hashlib.sha256(text.encode("utf-8")).hexdigest() == record["text_sha256"]
        # Older journals only kept the digest of the center's canonical send
        # payload. Rebuild those bytes from the full text and thread link.
        reply_to = item.get("reply_to")
        if reply_to is not None:
            if not isinstance(reply_to, dict) or not isinstance(reply_to.get("message_id"), str):
                return False
            reply_to = reply_to["message_id"]
        payload = json.dumps({"reply_to": reply_to, "text": text}, ensure_ascii=False,
                             sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest() == record["payload_sha256"]
    except UnicodeEncodeError:
        return False


def find_own(client, path, record, request_id):
    known_id = record.get("sent", {}).get("id")
    after = record.get("own_after")
    seen = {after}
    found = None

    def accept(item):
        sent = own_message(item, request_id)
        record.pop("own_after", None)
        record["sent"] = sent
        save_record(path, record)
        return sent

    for _ in range(MAX_PAGES):
        page = client.messages("GET", record, after=after)
        items = page_items(page)
        for item in items:
            if (item.get("account_user_id") and (known_id is None or item.get("id") == known_id)
                    and matches_own(item, record, request_id)):
                if item.get("request_id") == request_id or known_id is not None:
                    return accept(item)
                # A text-only match may also be a verbatim quote of the request
                # posted later by Dot. The earliest copy is the one we sent.
                if found is None or created_at(item.get("created_at")) < created_at(found.get("created_at")):
                    found = item
        after = next_cursor(page, items, seen)
        if after != record.get("own_after"):
            if after is None:
                record.pop("own_after", None)
            else:
                record["own_after"] = after
            save_record(path, record)
        if after is None:
            break
    return accept(found) if found is not None else None


def retry_before_write(action, deadline, *, room_lookup=False):
    while True:
        try:
            return action()
        except Retry as error:
            if not room_lookup and not isinstance(error, BeforeWrite):
                raise
            reason = str(error) if isinstance(error, BeforeWrite) else ROOM_LOOKUP_FAILED
        remaining = deadline - time.monotonic()
        if remaining <= 1:
            break
        time.sleep(1)
        if time.monotonic() >= deadline:
            break
    raise Rejected(UNSENT_PREFIX + reason)


def send(client, path, record, project, digest, request_id, text, reply_to):
    text_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if record is not None:
        record["text_sha256"] = text_digest
        return recover_send(client, path, record, request_id)

    deadline = time.monotonic() + DOT_SEND_SECONDS
    record = {"project": project, "payload_sha256": digest, "text_sha256": text_digest}
    body = {
        "content": {"text": text, "attachments": []},
        "request_id": request_id,
        "idempotency_token": request_id,
    }
    if reply_to is not None:
        body["reply_to"] = {"message_id": reply_to}

    def journal_before_post():
        if time.monotonic() >= deadline:
            raise Rejected(UNSENT_PREFIX + CONNECT_TIMEOUT)
        # Once journaled, a later invocation can only recover from history.
        save_record(path, record)

    try:
        room, account_digest = retry_before_write(client.primary, deadline, room_lookup=True)
        record.update(room=room, account_digest=account_digest)
        value = retry_before_write(
            lambda: client.messages("POST", record, body=body,
                                    before_request=journal_before_post),
            deadline,
        )
        sent = own_message(value, request_id)
    except Rejected as error:
        if "room" in record or str(error) in UNSENT_ERRORS:
            save_record(path, {**record, "rejected": str(error)})
        raise
    except (Retry, DotError):
        if "room" not in record:
            raise
        return recover_send(client, path, record, request_id)
    save_record(path, {**record, "sent": sent})
    return {"state": "sent"}


def recover_send(client, path, record, request_id):
    try:
        if find_own(client, path, record, request_id) is not None:
            return {"state": "sent"}
    except DotError as error:
        return {"state": "pending", "error": str(error)}
    except Retry:
        pass
    return {"state": "pending"}


def earlier(previous, candidate):
    if previous is None or created_at(candidate["time"]) < created_at(previous["time"]):
        return candidate
    if created_at(candidate["time"]) == created_at(previous["time"]) and previous["id"] != candidate["id"]:
        return {**previous, "tie": True}
    return previous


def reply_kind(item, own_id):
    reply_to = item.get("reply_to")
    if reply_to is None:
        return "unthreaded"
    if isinstance(reply_to, dict) and reply_to.get("message_id") == own_id:
        return "direct"
    return "other"


def reply_text(item):
    if item.get("deleted_at") is not None:
        return None
    text = object_value(item.get("content", {})).get("text")
    if text is not None and not isinstance(text, str):
        raise DotError(PROTOCOL_ERROR)
    if text is not None:
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise DotError(PROTOCOL_ERROR) from None
    return text


def inspect_page(items, after, own, scan, local):
    sent_at = created_at(own["created_at"])
    for item in items:
        if item.get("account_user_id") is None:
            continue
        timestamp = item.get("created_at")
        if created_at(timestamp) < sent_at:
            continue
        message_id = identifier(item.get("id"))
        if message_id == own["id"]:
            continue
        author = identifier(item.get("account_user_id"))
        if author == own["account_user_id"]:
            if scan.get("owner") is None or created_at(timestamp) < created_at(scan["owner"]):
                scan["owner"] = timestamp
            continue
        # Personal-room attribution uses participant IDs. Role labels do not
        # identify Dot, and multiple other authors make the reply ambiguous.
        if scan.setdefault("author", author) != author:
            scan["multiple_authors"] = True
        kind = reply_kind(item, own["id"])
        candidate = {"time": timestamp, "id": message_id, "after": after, "kind": kind}
        scan["first"] = earlier(scan.get("first"), candidate)
        if kind == "direct" and item.get("deleted_at") is None:
            scan["direct"] = earlier(scan.get("direct"), candidate)
        local[message_id] = item


def choose_reply(client, record, own, scan, local):
    if scan.get("multiple_authors"):
        return {"state": "ambiguous"}
    candidate = scan.get("direct")
    if candidate is None:
        candidate = scan.get("first")
        if candidate is None:
            return {"state": "ambiguous" if scan.get("owner") else "sent"}
        candidate_time = created_at(candidate["time"])
        if (candidate["kind"] != "unthreaded" or candidate.get("tie")
                or candidate_time <= created_at(own["created_at"])
                or (scan.get("owner") and created_at(scan["owner"]) <= candidate_time)):
            return {"state": "ambiguous"}

    # Keep only identifiers and timestamps on disk when a scan spans calls.
    item = local.get(candidate["id"])
    if item is None:
        page = client.messages("GET", record, after=candidate["after"])
        item = next((item for item in page_items(page) if item.get("id") == candidate["id"]), {})
    if (item.get("account_user_id") == scan["author"] and item.get("created_at") == candidate["time"]
            and reply_kind(item, own["id"]) == candidate["kind"]):
        text = reply_text(item)
        if text:
            return {"state": "reply", "text": text}
    return {"state": "ambiguous"}


def find_reply(client, path, record, own):
    scan = record.get("reply_scan", {}).copy()
    after = scan.pop("after", own["id"])
    seen = {after}
    local = {}
    for _ in range(MAX_PAGES):
        page = client.messages("GET", record, after=after)
        items = page_items(page)
        inspect_page(items, after, own, scan, local)
        after = next_cursor(page, items, seen)
        if after is None:
            if record.pop("reply_scan", None) is not None:
                save_record(path, record)
            return choose_reply(client, record, own, scan, local)
        record["reply_scan"] = {**scan, "after": after}
        save_record(path, record)
    return {"state": "sent"}


def poll(client, path, record, request_id):
    sent = record.get("sent")
    try:
        if sent is None or "account_user_id" not in sent:
            own = find_own(client, path, record, request_id)
            if own is None:
                return {"state": "pending" if sent is None else "sent"}
            sent = own
        return find_reply(client, path, record, sent)
    except DotError as error:
        return {"state": "pending", "error": str(error)}


def run(verb, root, binary, project, task, digest, payload):
    if verb not in {"dot-send", "dot-poll"} or not TASK_ID.fullmatch(task) or not SHA.fullmatch(digest):
        raise DotError("некорректный запрос Dot")
    if verb == "dot-send" and hashlib.sha256(payload).hexdigest() != digest:
        raise DotError("запрос Dot не совпадает с одобренным текстом")
    state = root / "dot"
    state.mkdir(mode=0o700, exist_ok=True)
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise DotError(PROTOCOL_ERROR)
    lock = os.open(state / "room.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Retry() from None
        request_id = task.removeprefix("task-")
        path = state / (request_id + ".json")
        try:
            record = load_record(path, project, digest)
            if verb == "dot-send":
                text, reply_to = send_payload(payload, task)
                if record is not None and record.get("sent") is not None:
                    return {"state": "sent"}
            elif record is None:
                return {"state": "unsent"}
            if record is not None and record.get("rejected"):
                return {"state": "error", "error": record["rejected"]}
            client = Client(Path.home() / ".codex" / "auth.json", codex_version(binary))
        except DotError as error:
            if path.exists():
                return {"state": "pending", "error": str(error)}
            raise
        if verb == "dot-send":
            return send(client, path, record, project, digest, request_id, text, reply_to)
        return poll(client, path, record, request_id)
    finally:
        os.close(lock)


def timeout(_signal, _frame):
    raise OperationTimeout()


def main(argv):
    try:
        signal.signal(signal.SIGALRM, timeout)
        verb, root, binary, project, task, digest = argv
        signal.alarm(DOT_SEND_SECONDS + HTTP_SECONDS if verb == "dot-send" else OPERATION_SECONDS)
        payload = sys.stdin.buffer.read(MAX_PAYLOAD + 1) if verb == "dot-send" else b""
        if len(payload) > MAX_PAYLOAD:
            raise DotError("некорректный запрос Dot")
        result = run(verb, Path(root), binary, project, task, digest, payload)
    except DotError as error:
        result = {"state": "error", "error": str(error)}
    except (Retry, subprocess.TimeoutExpired):
        result = {"state": "retry"}
    except Exception:
        # Transport failures can hold headers and JSON errors can hold the
        # original document. Unexpected failures do not prove absence of a
        # write, and neither exceptions nor response bodies leave the endpoint.
        result = {"state": "retry"}
    finally:
        signal.alarm(0)
    print(json.dumps({"version": DOT_WIRE_VERSION, **result}, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
