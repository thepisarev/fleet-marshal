"""Worker test/build receipts.

An agent saying "the tests passed" is not evidence. A receipt is produced by the
process that actually ran the command and records the worker, the exact argv, the
input hash, both timestamps, the exit code and the output/artifact hashes.

Two properties make a receipt hard to fabricate after the fact:

* **challenge binding** — the executor first records `worker_run_requested` with
  a fresh random `challenge_id`, the worker name, the exact argv and the input
  hash. A receipt is accepted only against an outstanding challenge, and only
  once, so a receipt cannot be replayed or invented for work never requested;
* **keyed MAC** — the receipt writer signs the receipt with a per-state-directory
  key stored `0600` outside the ledger, so a plain ledger edit cannot mint one.

Residual risk, stated plainly: any process running as the same UID can read the
key file. This is integrity against a self-reporting or confused agent and
against replay, not a boundary against a compromised account.
"""

from __future__ import annotations

import hmac
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .errors import AiLinkError
from .util import (
    CHALLENGE_ID_RE,
    MAX_ARGV_ITEMS,
    check_string_list,
    hash_object,
    new_challenge_id,
    now_iso,
    sha256,
)


PRODUCER = "ai-link-worker-receipt"
KEY_BYTES = 32


def load_or_create_key(path: Path) -> bytes:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink receipt key: {path}")
    if path.exists():
        data = path.read_bytes()
        if len(data) != KEY_BYTES:
            raise AiLinkError(f"receipt key has an unexpected length: {path}")
        return data
    key = secrets.token_bytes(KEY_BYTES)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(descriptor, key)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return key


@dataclass
class WorkerRequest:
    challenge_id: str
    worker: str
    argv: list[str]
    input_sha256: str
    requested_at: str

    def to_payload(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "worker": self.worker,
            "argv": list(self.argv),
            "input_sha256": self.input_sha256,
            "requested_at": self.requested_at,
        }


class ReceiptWriter:
    def __init__(self, key_path: Path) -> None:
        self.key_path = Path(key_path)
        self._key: bytes | None = None

    @property
    def key(self) -> bytes:
        if self._key is None:
            self._key = load_or_create_key(self.key_path)
        return self._key

    def request(self, worker: str, argv: Sequence[str], input_bytes: bytes) -> WorkerRequest:
        items = check_string_list(list(argv), "argv", max_items=MAX_ARGV_ITEMS)
        if not items:
            raise AiLinkError("a worker request needs a command")
        return WorkerRequest(
            challenge_id=new_challenge_id(),
            worker=worker,
            argv=items,
            input_sha256=sha256(input_bytes),
            requested_at=now_iso(),
        )

    def mac(self, unsigned: dict[str, Any]) -> str:
        return hmac.new(self.key, hash_object(unsigned).encode("ascii"), "sha256").hexdigest()

    def sign(
        self,
        request: WorkerRequest,
        *,
        started_at: str,
        finished_at: str,
        exit_code: int,
        output: bytes,
        artifact_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Produce the receipt for a command this process actually observed."""
        if not CHALLENGE_ID_RE.fullmatch(request.challenge_id):
            raise AiLinkError("malformed challenge id")
        unsigned = {
            "challenge_id": request.challenge_id,
            "worker": request.worker,
            "argv": list(request.argv),
            "input_sha256": request.input_sha256,
            "started_at": started_at,
            "finished_at": finished_at,
            "exit_code": exit_code,
            "output_sha256": sha256(output),
            "output_bytes": len(output),
            "artifact_sha256": artifact_sha256,
            "produced_by": PRODUCER,
        }
        return {**unsigned, "mac": self.mac(unsigned)}

    def verify(self, receipt: dict[str, Any]) -> bool:
        if receipt.get("produced_by") != PRODUCER:
            return False
        unsigned = {key: value for key, value in receipt.items() if key != "mac"}
        try:
            expected = self.mac(unsigned)
        except AiLinkError:  # pragma: no cover - key problems raise earlier
            return False
        return hmac.compare_digest(expected, str(receipt.get("mac", "")))

    def to_payload(self, receipt: dict[str, Any]) -> dict[str, Any]:
        if not self.verify(receipt):
            raise AiLinkError(
                "refusing a worker receipt that this host did not produce: "
                "the MAC does not verify, so it is a self-report, not evidence"
            )
        unsigned = {key: value for key, value in receipt.items() if key != "mac"}
        return {"receipt": receipt, "receipt_sha256": hash_object(unsigned)}
