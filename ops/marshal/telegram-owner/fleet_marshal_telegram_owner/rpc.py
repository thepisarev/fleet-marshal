"""AI-Link owner RPC through the installed signed gateway, never the ledger."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

from fleet_marshal.errors import (
    AiLinkError,
    ConflictError,
    ForbiddenError,
    NotEnabledError,
    UnavailableError,
    UsageError,
)
from fleet_marshal.owner_client import OwnerClient, OwnerOutbox, TransportResult


class LocalGatewayTransport:
    """Invoke the same production gateway used as the forced SSH command."""

    def __init__(self, gateway: Path | str, *, timeout: int = 120, trusted_uids: frozenset[int] = frozenset({0})) -> None:
        self.gateway = Path(gateway)
        self.timeout = timeout
        self.trusted_uids = trusted_uids

    def _validate(self) -> None:
        if self.gateway.is_symlink():
            raise UnavailableError("refusing symlink owner gateway")
        try:
            info = self.gateway.stat()
        except OSError as error:
            raise UnavailableError("owner gateway is unavailable") from error
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_mode & stat.S_IXUSR:
            raise UnavailableError("owner gateway is not an executable single-link regular file")
        if info.st_uid not in self.trusted_uids or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise UnavailableError("owner gateway has an unsafe owner or mode")

    def send(self, frame: bytes) -> TransportResult:
        self._validate()
        try:
            result = subprocess.run(
                [str(self.gateway)],
                input=frame,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                check=False,
                timeout=self.timeout,
                env={"HOME": str(Path.home()), "PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UnavailableError("local owner gateway transport failed") from error
        return TransportResult(result.returncode, result.stdout, result.stderr[:8192])


class RPC:
    def __init__(self, *, key: Path, gateway: Path, outbox: Path, timeout: int = 120) -> None:
        self.outbox = OwnerOutbox(outbox)
        self.client = OwnerClient(
            key_path=key,
            transport=LocalGatewayTransport(gateway, timeout=timeout),
            outbox=self.outbox,
        )

    def call(self, operation: str, args: dict[str, Any] | None = None, *, request_id: str | None = None) -> Any:
        response = self.client.call(operation, args or {}, request_id=request_id)
        return self._json(response)

    def read(self, operation: str, args: dict[str, Any] | None = None) -> Any:
        response = self.client.read(operation, args or {})
        return self._json(response)

    def retry(self, request_id: str) -> Any:
        response = self.client.retry(request_id)
        return self._json(response)

    @staticmethod
    def _json(response: Any) -> Any:
        if not response.ok:
            message = response.error or f"owner RPC failed with code {response.code}"
            error_type = {
                UsageError.exit_code: UsageError,
                UnavailableError.exit_code: UnavailableError,
                ConflictError.exit_code: ConflictError,
                ForbiddenError.exit_code: ForbiddenError,
                NotEnabledError.exit_code: NotEnabledError,
            }.get(response.code, AiLinkError)
            raise error_type(message)
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("owner RPC returned invalid JSON") from error

    def has_staged(self, request_id: str) -> bool:
        try:
            self.outbox.request(request_id)
        except AiLinkError:
            return False
        return True

    def action(self, row: Any) -> Any:
        args = {
            "task_id": row["task_id"],
            "packet_sha256": row["packet_sha256"],
            "expected_seq": int(row["expected_seq"]),
            "expected_status": row["expected_status"],
        }
        operation = row["action"]
        if operation == "tell":
            args = {"task_id": row["task_id"], "text": row["answer_text"]}
        elif operation == "interrupt":
            args = {"task_id": row["task_id"]}
        elif operation == "answer":
            args.update(question_id=row["question_id"], text=row["answer_text"])
        elif operation == "cancel":
            args["reason"] = "cancelled by the allowlisted owner in Telegram"
        elif operation == "retry":
            args["reason"] = "retried by the allowlisted owner in Telegram"
        if self.has_staged(row["request_id"]):
            return self.retry(row["request_id"])
        return self.call(operation, args, request_id=row["request_id"])
