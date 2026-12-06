"""Verify owner decisions submitted to the coordinator.

The forced-command SSH key authenticates the connection. A separate MAC
authenticates the decision so access to the transport alone cannot authorize
a task.

An intent is a small canonical JSON document with a keyed MAC::

    {"schema_version": 1, "intent": "approve",
     "task_id": "task-...", "packet_sha256": "...", "text": null,
     "issued_at": "2026-08-12T09:00:00Z", "nonce": "...",
     "mac": "..."}

What that buys, stated exactly:

* an approval names the task **and** the packet hash, so a relay cannot move an
  approval from the task the owner read to a different one;
* it expires, so a captured intent is not a permanent credential;
* it carries a nonce that is remembered, so it cannot be replayed inside its own
  freshness window;
* the MAC is verified before the intent means anything, in constant time.

What it does **not** buy, and this matters: the MAC proves the holder of the
owner key produced this document. If the owner chooses to let an automated relay
hold that key, then that relay can approve. The key belongs on the machine where
the owner reads the diff and decides — not on a bot host.

There is no HTTP surface anywhere in this design, by intent. The ingress is a
program behind a forced command, reachable only by a key the owner installed.
"""

from __future__ import annotations

import datetime as dt
import hmac
import json
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import AiLinkError, ForbiddenError
from .util import (
    MAX_TEXT_BYTES,
    TASK_ID_RE,
    canonical_json,
    check_hex64,
    check_text,
    now_iso,
    parse_iso,
)


INTENTS = ("approve", "answer", "cancel", "retry")
INTENT_FIELDS = {
    "schema_version",
    "intent",
    "task_id",
    "packet_sha256",
    "text",
    "issued_at",
    "nonce",
}
SCHEMA_VERSION = 1

MAX_INTENT_BYTES = 16 * 1024
#: Wide enough for a phone on a slow link and a few seconds of clock drift,
#: narrow enough that a captured intent is worthless by the time it is noticed.
FRESHNESS_SECONDS = 300
NONCE_BYTES = 16
MIN_KEY_BYTES = 32
MAX_NONCE_ENTRIES = 4096


class IntentError(AiLinkError):
    """A document that did not prove it came from the owner."""


@dataclass(frozen=True)
class Intent:
    intent: str
    task_id: str
    packet_sha256: str | None
    text: str | None
    issued_at: str
    nonce: str

    def unsigned(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "intent": self.intent,
            "task_id": self.task_id,
            "packet_sha256": self.packet_sha256,
            "text": self.text,
            "issued_at": self.issued_at,
            "nonce": self.nonce,
        }

    def describe(self) -> str:
        target = f"{self.intent} {self.task_id}"
        if self.packet_sha256:
            target += f" @{self.packet_sha256[:12]}"
        return target


# --------------------------------------------------------------------------
# the key
# --------------------------------------------------------------------------


def load_key(path: Path | str, *, generate_command: str = "ai-link intent --generate-key") -> bytes:
    """The shared owner key. Anything less than owner-only is not a key."""
    target = Path(path)
    if target.is_symlink():
        raise IntentError(f"refusing symlink key file: {target}")
    try:
        info = target.stat()
    except FileNotFoundError as error:
        raise IntentError(
            f"no owner ingress key at {target}; generate one with "
            f"`{generate_command}` and install the same bytes on the "
            "machine the owner approves from"
        ) from error
    if not stat.S_ISREG(info.st_mode):
        raise IntentError(f"the key must be a regular file: {target}")
    if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise IntentError(
            f"{target} is readable by somebody other than its owner; a key "
            "anybody can read authenticates nobody"
        )
    if info.st_nlink != 1:
        raise IntentError(f"the key file has more than one hard link: {target}")
    data = target.read_bytes().strip()
    if len(data) < MIN_KEY_BYTES:
        raise IntentError(f"the owner key must be at least {MIN_KEY_BYTES} bytes")
    return data


def generate_key() -> bytes:
    return secrets.token_hex(32).encode("ascii")


def write_key(path: Path | str) -> Path:
    """Create a key nobody else can read, and never overwrite an existing one."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        os.write(descriptor, generate_key() + b"\n")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return target


# --------------------------------------------------------------------------
# producing and verifying
# --------------------------------------------------------------------------


def build_intent(
    intent: str,
    task_id: str,
    *,
    packet_sha256: str | None = None,
    text: str | None = None,
    issued_at: str | None = None,
) -> Intent:
    if intent not in INTENTS:
        raise IntentError(f"unknown owner intent: {intent!r}")
    if not TASK_ID_RE.fullmatch(str(task_id)):
        raise IntentError("intent.task_id is malformed")
    if intent == "approve":
        check_hex64(packet_sha256, "intent.packet_sha256")
    elif packet_sha256 is not None:
        raise IntentError("only an approval is bound to a packet hash")
    if intent == "answer":
        check_text(text, "intent.text", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    elif text is not None:
        check_text(text, "intent.text", max_bytes=4096, allow_newlines=True)
    return Intent(
        intent=intent,
        task_id=task_id,
        packet_sha256=packet_sha256,
        text=text,
        issued_at=issued_at or now_iso(),
        nonce=secrets.token_hex(NONCE_BYTES),
    )


def sign(intent: Intent, key: bytes) -> bytes:
    unsigned = intent.unsigned()
    mac = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    return canonical_json({**unsigned, "mac": mac}) + b"\n"


def verify(
    document: bytes, key: bytes, *, now: dt.datetime | None = None
) -> Intent:
    """Parse and authenticate. Every failure is a refusal, never a repair."""
    if not document:
        raise IntentError("the owner intent is read from stdin and was empty")
    if len(document) > MAX_INTENT_BYTES:
        raise IntentError(f"an owner intent must be under {MAX_INTENT_BYTES} bytes")
    try:
        value = json.loads(document.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise IntentError("the owner intent is not parseable JSON") from error
    if not isinstance(value, dict):
        raise IntentError("the owner intent must be a JSON object")
    unexpected = set(value) - INTENT_FIELDS - {"mac"}
    if unexpected:
        raise IntentError(f"unknown intent fields: {', '.join(sorted(unexpected))}")
    missing = (INTENT_FIELDS | {"mac"}) - set(value)
    if missing:
        raise IntentError(f"the intent is missing: {', '.join(sorted(missing))}")
    if value["schema_version"] != SCHEMA_VERSION:
        raise IntentError(f"the intent must declare schema_version {SCHEMA_VERSION}")

    mac = value["mac"]
    if not isinstance(mac, str):
        raise IntentError("intent.mac must be a string")
    unsigned = {field: value[field] for field in INTENT_FIELDS}
    expected = hmac.new(key, canonical_json(unsigned), "sha256").hexdigest()
    # Constant time, and before any field is trusted for anything.
    if not hmac.compare_digest(expected, mac):
        raise ForbiddenError(
            "the owner intent is not signed by the owner key on this host"
        )

    intent = value["intent"]
    if intent not in INTENTS:
        raise IntentError(f"unknown owner intent: {intent!r}")
    if not isinstance(value["task_id"], str) or not TASK_ID_RE.fullmatch(value["task_id"]):
        raise IntentError("intent.task_id is malformed")
    if intent == "approve":
        check_hex64(value["packet_sha256"], "intent.packet_sha256")
    elif value["packet_sha256"] is not None:
        raise IntentError("only an approval is bound to a packet hash")
    if intent == "answer":
        check_text(value["text"], "intent.text", max_bytes=MAX_TEXT_BYTES, allow_newlines=True)
    elif value["text"] is not None:
        check_text(value["text"], "intent.text", max_bytes=4096, allow_newlines=True)
    nonce = value["nonce"]
    if not isinstance(nonce, str) or len(nonce) != NONCE_BYTES * 2:
        raise IntentError("intent.nonce is malformed")
    try:
        int(nonce, 16)
    except ValueError as error:
        raise IntentError("intent.nonce is not hexadecimal") from error

    issued = parse_iso(value["issued_at"], "intent.issued_at")
    current = now or dt.datetime.now(dt.timezone.utc)
    age = (current - issued).total_seconds()
    if age > FRESHNESS_SECONDS:
        raise IntentError(
            f"the owner intent is {int(age)}s old; approvals expire after "
            f"{FRESHNESS_SECONDS}s so a captured one is not a standing credential"
        )
    if age < -FRESHNESS_SECONDS:
        raise IntentError("the owner intent is dated in the future; check the clocks")

    return Intent(
        intent=intent,
        task_id=value["task_id"],
        packet_sha256=value["packet_sha256"],
        text=value["text"],
        issued_at=value["issued_at"],
        nonce=nonce,
    )


# --------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------


class NonceLog:
    """Remembers nonces for as long as an intent could still be fresh.

    Freshness alone leaves a replay window; the ledger's idempotency alone would
    catch a repeated approval but not a repeated *answer*. This closes both, and
    it stays bounded because anything older than the window is unusable anyway.
    """

    def __init__(self, path: Path | str, window: int = FRESHNESS_SECONDS * 2) -> None:
        self.path = Path(path)
        self.window = window

    def _load(self, now: dt.datetime) -> dict[str, str]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except OSError as error:  # pragma: no cover - unreadable state dir
            raise IntentError(f"cannot read the nonce log: {error}") from error
        entries: dict[str, str] = {}
        for line in raw.splitlines()[-MAX_NONCE_ENTRIES:]:
            nonce, _, seen = line.partition(" ")
            if not nonce or not seen:
                continue
            try:
                age = (now - parse_iso(seen, "seen_at")).total_seconds()
            except AiLinkError:
                continue
            if age <= self.window:
                entries[nonce] = seen
        return entries

    def remember(self, nonce: str, now: dt.datetime | None = None) -> None:
        current = now or dt.datetime.now(dt.timezone.utc)
        entries = self._load(current)
        if nonce in entries:
            raise ForbiddenError(
                "this owner intent was already used; a replayed approval is "
                "refused even inside its freshness window"
            )
        entries[nonce] = now_iso()
        body = "".join(f"{key} {value}\n" for key, value in entries.items())
        temporary = self.path.with_suffix(".tmp")
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        try:
            os.write(descriptor, body.encode("utf-8"))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, self.path)
