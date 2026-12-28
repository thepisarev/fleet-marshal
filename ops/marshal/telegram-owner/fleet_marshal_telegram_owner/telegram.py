"""Small bounded Telegram Bot API client (outbound HTTPS and long polling only)."""

from __future__ import annotations

import http.client
import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


OFFICIAL_API = "https://api.telegram.org"
MAX_RESPONSE = 2 * 1024 * 1024


class TelegramError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool = False, retry_after: int = 0, conflict: bool = False, missing_message: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after
        self.conflict = conflict
        self.missing_message = missing_message


def _missing_edit(method: str, code: int, value: dict[str, Any]) -> bool:
    # Only a definitive rejection justifies sending a replacement. Never copy
    # a Telegram description (potentially containing private data) into logs.
    return (method == "editMessageText" and code == 400
            and value.get("description") == "Bad Request: message to edit not found")


@dataclass(frozen=True)
class Identity:
    bot_id: int
    username: str


class TelegramAPI:
    def __init__(self, token: str, *, timeout: int = 45, base_url: str = OFFICIAL_API) -> None:
        self._token = token
        self.timeout = timeout
        self._base = base_url.rstrip("/")

    def call(self, method: str, payload: dict[str, Any] | None = None, *, timeout: int | None = None) -> Any:
        if not method.isascii() or not method.replace("_", "").isalnum() or len(method) > 64:
            raise TelegramError("invalid Bot API method")
        body = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            request = urllib.request.Request(
                f"{self._base}/bot{self._token}/{method}",
                data=body,
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "ai-link-owner/1"},
            )
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                raw = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as error:
            raw = error.read(MAX_RESPONSE + 1)
            value = self._decode(raw, allow_failure=True)
            parameters = value.get("parameters") if isinstance(value, dict) else None
            retry_after = parameters.get("retry_after", 0) if isinstance(parameters, dict) else 0
            conflict = error.code == 409
            raise TelegramError(
                f"Telegram rejected {method} with HTTP {error.code}",
                retryable=error.code == 429 or error.code >= 500,
                retry_after=int(retry_after) if isinstance(retry_after, int) else 0,
                conflict=conflict,
                missing_message=_missing_edit(method, error.code, value),
            ) from None
        except (ValueError, http.client.InvalidURL):
            raise TelegramError(f"Invalid Telegram request URL for {method}") from None
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as error:
            # urllib exception objects can retain the request URL, and the Bot
            # API token lives in that URL.  Do not chain transport exceptions
            # into systemd stderr or --check tracebacks.
            del error
            raise TelegramError(f"Telegram transport failed for {method}", retryable=True) from None
        value = self._decode(raw)
        if not value.get("ok"):
            code = value.get("error_code")
            parameters = value.get("parameters") or {}
            raise TelegramError(
                f"Telegram rejected {method} with API code {code}",
                retryable=code == 429 or (isinstance(code, int) and code >= 500),
                retry_after=parameters.get("retry_after", 0) if isinstance(parameters, dict) else 0,
                conflict=code == 409,
                missing_message=_missing_edit(method, code, value),
            )
        return value.get("result")

    @staticmethod
    def _decode(raw: bytes, *, allow_failure: bool = False) -> dict[str, Any]:
        if len(raw) > MAX_RESPONSE:
            raise TelegramError("Telegram response exceeded its bound")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise TelegramError("Telegram returned invalid JSON") from error
        if not isinstance(value, dict) or (not allow_failure and "ok" not in value):
            raise TelegramError("Telegram returned an invalid response object")
        return value

    def identity(self) -> Identity:
        result = self.call("getMe")
        if not isinstance(result, dict) or not isinstance(result.get("id"), int) or not isinstance(result.get("username"), str):
            raise TelegramError("getMe returned an incomplete identity")
        return Identity(result["id"], result["username"])

    def assert_no_webhook(self) -> None:
        result = self.call("getWebhookInfo")
        if not isinstance(result, dict) or result.get("url"):
            raise TelegramError("the bot has a webhook; refusing to start a competing poller", conflict=True)

    def updates(self, offset: int | None, limit: int, poll_timeout: int) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "limit": limit,
            "timeout": poll_timeout,
            "allowed_updates": ["message", "callback_query"],
        }
        if offset is not None:
            payload["offset"] = offset
        result = self.call("getUpdates", payload, timeout=poll_timeout + 15)
        if not isinstance(result, list) or any(not isinstance(item, dict) for item in result):
            raise TelegramError("getUpdates returned a malformed list")
        return result

    def send_message(self, payload: dict[str, Any]) -> int | None:
        result = self.call("sendMessage", payload)
        if isinstance(result, dict) and isinstance(result.get("message_id"), int):
            return result["message_id"]
        return None

    def edit_message(self, payload: dict[str, Any]) -> int | None:
        result = self.call("editMessageText", payload)
        if isinstance(result, dict) and isinstance(result.get("message_id"), int):
            return result["message_id"]
        message_id = payload.get("message_id")
        return message_id if isinstance(message_id, int) else None

    def answer_callback(self, callback_id: str, text: str = "") -> None:
        payload: dict[str, Any] = {"callback_query_id": callback_id}
        if text:
            payload["text"] = text[:200]
        self.call("answerCallbackQuery", payload)
