"""Client side of the control plane.

Two backends implement the same small surface the engine needs:

`LocalLedgerBackend`
    The shipped default. Reads and appends the JSONL ledger directly. Honest
    about what it is: an audit trail owned by the same UID that runs executors.

`BrokerBackend`
    Talks to `ai-link-control` over its unix socket. The executor has no write
    access to the store at all, so sequence assignment, the transition check and
    idempotency all happen on the far side of a privilege boundary.

The engine does not care which one it has; `ai-link doctor` reports it, and
`SECURITY.md` explains why the difference matters.
"""

from __future__ import annotations

import base64
import errno
import json
import socket
import threading
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .errors import AiLinkError, ConflictError, ControlTransportError, ForbiddenError, UnavailableError
from .ledger import Ledger, segment_start, validate_idempotency_key, validate_record_shape
from .compaction import original_record
from .roles import UNRESTRICTED, authorize
from .state import TaskState, extend_projection, project
from .util import SHA_RE, TASK_ID_RE, ZERO_HASH, canonical_json, hash_object, sha256


MAX_RESPONSE_BYTES = 64 * 1024 * 1024
HISTORY_PAGE_BYTES = 4 * 1024 * 1024
#: Bound the number of verified records a client retains after projection.
#: The window serves recent-event reads such as lease checks and owner watch.
TAIL_WINDOW = 4096
#: Long enough for a real append under load, short enough that a wedged service
#: is a visible failure rather than a minute of silence.
CALL_TIMEOUT = 20.0


def task_history(records):
    """Expose the original event IDs and cursors retained in a verified segment."""
    for physical in records:
        logical = original_record(physical)
        if logical is not None:
            yield logical


class SegmentChanged(AiLinkError):
    """The authority replaced the pinned history while paging it."""


class ControlBackend:
    name = "control"
    #: The role this client believes it holds. The broker does not take the
    #: client's word for it — it reads the peer UID from the kernel — so this is
    #: only used where there is no server to ask.
    role = UNRESTRICTED

    def head(self) -> dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError

    def records(self, since: int = 0) -> list[dict[str, Any]]:  # pragma: no cover
        raise NotImplementedError

    def append(
        self,
        *,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        expected: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:  # pragma: no cover
        raise NotImplementedError

    def reserve(
        self, *, dedupe_key: str, task_id: str, prompt_sha256: str,
        execution_profile: str = "packet-review",
        test_policy: str | None = None,
    ) -> dict[str, Any]:  # pragma: no cover
        raise NotImplementedError

    def release(self, *, dedupe_key: str, task_id: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def node_mutate(
        self,
        *,
        operation: str,
        args: dict[str, Any],
        mutation_id: str,
        mutation_sha256: str,
    ) -> dict[str, Any]:  # pragma: no cover
        raise NotImplementedError

    def mint_agent_capability(self, request: dict[str, Any]) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def claim_agent_admission(self, source_host: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def complete_agent_admission(
        self, task_id: str, claim_nonce: str, attestation: dict[str, Any]
    ) -> dict[str, Any]:
        raise NotImplementedError

    def refuse_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str
    ) -> dict[str, Any]:
        raise NotImplementedError

    def defer_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str, *, attempted: bool = True
    ) -> dict[str, Any]:
        raise NotImplementedError

class LocalLedgerBackend(ControlBackend):
    """The shipped default: one UID, one file, no boundary.

    The role allowlist is applied here too, but be exact about what that is
    worth: a process that can write the ledger can also import this module
    without it. It catches a wiring mistake — a scheduler trying to approve its
    own task — and it is not an authority against a hostile executor. Only the
    broker is that, and `ai-link doctor` says which one is in force.
    """

    name = "local-ledger"
    authority = "same-uid-ledger"

    def __init__(self, ledger: Ledger, role: str = UNRESTRICTED) -> None:
        self.ledger = ledger
        self.role = role

    def head(self) -> dict[str, Any]:
        return self.ledger.digest()

    def records(self, since: int = 0) -> list[dict[str, Any]]:
        return [record for record in self.ledger.read_verified() if record["seq"] > since]

    def append(
        self,
        *,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        expected: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        authorize(self.role, event, idempotency_key)
        with self.ledger.transaction(True) as txn:
            return txn.append(event, task_id, payload, idempotency_key)

    def reserve(
        self, *, dedupe_key: str, task_id: str, prompt_sha256: str,
        execution_profile: str = "packet-review",
        test_policy: str | None = None,
    ) -> dict[str, Any]:
        """Resolve the key under the exclusive ledger lock.

        With one process and one file that lock genuinely is the serialisation
        point, so this is atomic for the same reason the broker's transaction is
        — and it derives the answer from the projection rather than from a
        second table that could disagree with it.
        """
        with self.ledger.transaction(True) as txn:
            for state in txn.states.values():
                if state.packet["dedupe_key"] != dedupe_key or state.is_terminal:
                    continue
                if (
                    state.packet["prompt_sha256"] != prompt_sha256
                    or state.packet.get("execution_profile", "packet-review") != execution_profile
                    or state.packet.get("test_policy") != test_policy
                ):
                    raise ConflictError(
                        f"dedupe key {dedupe_key!r} is held by {state.task_id} with "
                        "different content; one key names one piece of work"
                    )
                return {"created": False, "task_id": state.task_id}
        return {"created": True, "task_id": task_id}

    def release(self, *, dedupe_key: str, task_id: str) -> None:
        """Nothing to release: the reservation *is* the prepared task."""
        return None

    def node_mutate(self, **_request: Any) -> dict[str, Any]:
        raise UnavailableError(
            "owner node mutation requires the ai-link-control broker; a local "
            "same-UID ledger is not a lifecycle authority"
        )

    def mint_agent_capability(self, request: dict[str, Any]) -> bytes:
        raise UnavailableError(
            "managed task capabilities require the separate control authority"
        )

    def claim_agent_admission(self, source_host: str) -> dict[str, Any] | None:
        raise UnavailableError("host-native agent admission requires the control broker")

    def complete_agent_admission(
        self, task_id: str, claim_nonce: str, attestation: dict[str, Any]
    ) -> dict[str, Any]:
        raise UnavailableError("host-native agent admission requires the control broker")

    def refuse_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str
    ) -> dict[str, Any]:
        raise UnavailableError("host-native agent admission requires the control broker")

    def defer_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str, *, attempted: bool = True
    ) -> dict[str, Any]:
        raise UnavailableError("host-native agent admission requires the control broker")

class BrokerBackend(ControlBackend):
    """A thin, strict client. The server is the authority; this only asks."""

    name = "broker"
    authority = "ai-link-control service"

    def __init__(
        self,
        socket_path: Path | str,
        timeout: float = CALL_TIMEOUT,
        role: str = UNRESTRICTED,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        #: Declared for `doctor` only. The server reads the peer UID from the
        #: kernel and consults its own root-owned map; a client that lies about
        #: its role changes nothing except its own error messages.
        self.role = role

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        # One `with` around the socket for every path out of this function: a
        # connect that fails, a timeout, a refusal mid-conversation. A leaked
        # descriptor here is both a ResourceWarning and a socket the service
        # keeps a thread on.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout)
            try:
                connection.connect(str(self.socket_path))
            except (FileNotFoundError, ConnectionRefusedError, BlockingIOError) as error:
                raise ControlTransportError(
                    f"the ai-link control service is not reachable at {self.socket_path}: {error}"
                ) from error
            except PermissionError as error:
                raise UnavailableError(
                    f"no permission to use {self.socket_path}; the executor user must be "
                    "in the ai-link group and may need to re-login"
                ) from error
            except OSError as error:
                raise UnavailableError(f"cannot reach the control service: {error}") from error

            frame = json.dumps(request).encode("utf-8") + b"\n"
            try:
                connection.sendall(frame)
                connection.shutdown(socket.SHUT_WR)
            except OSError as error:
                # A server-side identity refusal may already be queued before
                # this process gets scheduled to write.  The refusal is still
                # the authoritative response; read it instead of replacing it
                # with an incidental local EPIPE/ENOTCONN/ECONNRESET.  Any
                # other local socket failure keeps its ordinary diagnosis.
                if error.errno not in {
                    errno.EPIPE, errno.ENOTCONN, errno.ECONNRESET,
                }:
                    raise UnavailableError(
                        f"control request transport failed: {error}"
                    ) from error
            chunks = bytearray()
            try:
                while len(chunks) < MAX_RESPONSE_BYTES:
                    piece = connection.recv(
                        min(65536, MAX_RESPONSE_BYTES - len(chunks))
                    )
                    if not piece:
                        break
                    chunks.extend(piece)
                    if b"\n" in piece:
                        break
            except socket.timeout as error:
                raise ControlTransportError(
                    f"the control service did not answer within {self.timeout}s"
                ) from error
            except ConnectionResetError as error:
                raise ControlTransportError("the control service reset the connection") from error
            raw = bytes(chunks).split(b"\n", 1)[0]
        if not raw:
            raise ControlTransportError(
                "the control service closed the connection without answering; "
                "check `journalctl -u ai-link-control`"
            )
        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("the control service returned unparseable JSON") from error
        if not isinstance(response, dict):
            raise AiLinkError("the control service returned a non-object response")
        if not response.get("ok"):
            detail = str(response.get("error", "refused"))
            # Preserve the authority's distinction between a caller that may
            # not do this and an otherwise valid write that lost a race.
            if detail.startswith("ForbiddenError") or detail.startswith("role:"):
                raise ForbiddenError(detail)
            if (
                "illegal transition" in detail
                or "lease" in detail
                or "lane capacity" in detail
                or "stale control snapshot" in detail
                or "write scope overlaps" in detail
                or "remote agent quota" in detail
            ):
                raise ConflictError(detail)
            raise AiLinkError(detail)
        return response

    def head(self) -> dict[str, Any]:
        response = self._call({"op": "head"})
        return {
            "records": response["records"],
            "head_sha256": response["head_sha256"],
            "tasks": response.get("tasks", 0),
        }

    def records(self, since: int = 0) -> list[dict[str, Any]]:
        return [record for page in self.record_pages(since) for record in page]

    def record_pages(self, since: int = 0) -> Iterator[list[dict[str, Any]]]:
        """History after ``since`` up to a pinned head, one bounded page at a time.

        A cold client folds pages into its projection as they arrive to bound
        memory use during replay.
        """
        if type(since) is not int or since < 0:
            raise AiLinkError("invalid history start sequence")
        head = self._call({"op": "head"})
        until, head_sha = head.get("seq"), head.get("head_sha256")
        if type(until) is not int or until < 0:
            raise AiLinkError("invalid history head sequence")
        if not isinstance(head_sha, str):
            raise AiLinkError("invalid history head hash")
        segment = head.get("segment_sha256")

        def invalid_page(detail: str) -> None:
            if self._call({"op": "head"}).get("segment_sha256") != segment:
                raise SegmentChanged("control history rotated during paging")
            raise AiLinkError(detail)

        while since < until:
            page = self._call({"op": "read", "since": since, "until": until,
                               "max_bytes": HISTORY_PAGE_BYTES}).get("records")
            if not isinstance(page, list) or not page:
                invalid_page("history page ended before its pinned head")
            for record in page:
                seq = record.get("seq") if isinstance(record, dict) else None
                if (isinstance(record, dict) and record.get("event") == "ledger_checkpoint"
                        and record is page[0] and since < segment_start(record)):
                    since = segment_start(record) - 1
                if type(seq) is not int or seq != since + 1 or seq > until:
                    invalid_page("history page sequence differs from its pinned head")
                since += 1
            last = page[-1]
            if since == until and last.get("record_sha256") != head_sha:
                invalid_page("history page head hash changed during reading")
            yield page

    def question_expiry_ttl(self) -> int | None:
        value = self._call({"op": "head"}).get("question_ttl")
        # A pre-upgrade authority does not advertise this policy.
        return value if type(value) is int and value > 0 else None

    def append(
        self,
        *,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        expected: dict[str, Any] | None = None,
        queue_after_approval: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if expected is None:
            states = project(
                [
                    {key: value for key, value in record.items() if key != "peer_uid"}
                    for record in self.records()
                ]
            )
            expected = expected_state(states.get(task_id))
        response = self._call(
            {
                "op": "append",
                "event": event,
                "task_id": task_id,
                "payload": payload,
                "idempotency_key": idempotency_key,
                "expected": expected,
                **({"queue_after_approval": queue_after_approval}
                   if queue_after_approval is not None else {}),
            }
        )
        # A duplicate is the server telling us this exact request already
        # happened — the same contract the local backend expresses with None.
        return None if response.get("duplicate") else response["record"]

    def reserve(
        self, *, dedupe_key: str, task_id: str, prompt_sha256: str,
        execution_profile: str = "packet-review",
        test_policy: str | None = None,
    ) -> dict[str, Any]:
        # The authority compares this digest only for reservations. Bind the
        # policy there without changing the packet's prompt hash, the RPC
        # shape or historical digests. The prefix cannot occur in a UTF-8
        # prompt, so the two reservation namespaces have distinct preimages.
        reservation_sha256 = prompt_sha256
        if test_policy is not None:
            reservation_sha256 = sha256(b"\xffai-link reserve\x00" + canonical_json({
                "prompt_sha256": prompt_sha256, "test_policy": test_policy,
            }))
        response = self._call(
            {
                "op": "reserve",
                "dedupe_key": dedupe_key,
                "task_id": task_id,
                "prompt_sha256": reservation_sha256,
                "execution_profile": execution_profile,
            }
        )
        return {"created": bool(response["created"]), "task_id": response["task_id"]}

    def release(self, *, dedupe_key: str, task_id: str) -> None:
        self._call({"op": "release", "dedupe_key": dedupe_key, "task_id": task_id})

    def node_mutate(
        self,
        *,
        operation: str,
        args: dict[str, Any],
        mutation_id: str,
        mutation_sha256: str,
    ) -> dict[str, Any]:
        return self._call(
            {
                "op": "node_mutate",
                "operation": operation,
                "args": args,
                "mutation_id": mutation_id,
                "mutation_sha256": mutation_sha256,
            }
        )["result"]

    def mint_agent_capability(self, request: dict[str, Any]) -> bytes:
        response = self._call({"op": "agent_mint", "request": dict(request)})
        try:
            return base64.b64decode(
                str(response["capability"]).encode("ascii"), validate=True
            )
        except (ValueError, KeyError) as error:
            raise AiLinkError("control service returned a malformed agent capability") from error

    def pro_service_digest(self, task_id: str, attempt: int, verb: str) -> str:
        response = self._call({
            "op": "pro_service_digest",
            "request": {"task_id": task_id, "attempt": attempt, "verb": verb},
        })
        digest = response.get("digest")
        if not isinstance(digest, str) or not SHA_RE.fullmatch(digest):
            raise AiLinkError("control service returned a malformed Pro service digest")
        return digest

    def claim_agent_admission(self, source_host: str) -> dict[str, Any] | None:
        response = self._call(
            {"op": "agent_admission_claim", "source_host": source_host}
        )
        admission = response.get("admission")
        if admission is not None and not isinstance(admission, dict):
            raise AiLinkError("control service returned a malformed agent admission")
        return admission

    def complete_agent_admission(
        self, task_id: str, claim_nonce: str, attestation: dict[str, Any]
    ) -> dict[str, Any]:
        return self._call(
            {
                "op": "agent_admission_complete",
                "task_id": task_id,
                "claim_nonce": claim_nonce,
                "attestation": dict(attestation),
            }
        )

    def refuse_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str
    ) -> dict[str, Any]:
        return self._call(
            {
                "op": "agent_admission_refuse",
                "task_id": task_id,
                "claim_nonce": claim_nonce,
                "detail": detail,
            }
        )

    def defer_agent_admission(
        self, task_id: str, claim_nonce: str, detail: str, *, attempted: bool = True
    ) -> dict[str, Any]:
        return self._call(
            {
                "op": "agent_admission_defer",
                "task_id": task_id,
                "claim_nonce": claim_nonce,
                "detail": detail,
                "attempted": attempted,
            }
        )

    def ping(self, *, transport_cooldowns: dict[str, Any] | None = None) -> dict[str, Any]:
        request = {"op": "ping"}
        if transport_cooldowns is not None:
            request["transport_cooldowns"] = transport_cooldowns
        return self._call(request)

    def refusals(self, limit: int = 20) -> list[dict[str, Any]]:
        """What the authority refused lately. Useful when a lane looks stuck."""
        return list(self._call({"op": "refusals", "limit": limit})["refusals"])


class ControlTransaction:
    """Transaction-shaped client view whose writes are serialized by the broker."""

    def __init__(self, ledger: "ControlLedger", exclusive: bool) -> None:
        self.ledger = ledger
        self.exclusive = exclusive
        self.states: dict[str, TaskState] = {}
        self.refresh()

    def refresh(self) -> None:
        self._window, self.states = self.ledger._read_snapshot()
        self._records: list[dict[str, Any]] | None = None

    @property
    def records(self) -> list[dict[str, Any]]:
        """Recent events under their original identities.

        Restoring them decompresses and hashes every retained record of the
        window, which most transactions never look at: do it on first use.
        """
        if self._records is None:
            self._records = list(task_history(self._window))
        return self._records

    def task(self, task_id: str) -> TaskState:
        state = self.states.get(task_id)
        if state is None:
            raise AiLinkError(f"unknown task: {task_id}")
        return state

    def has_key(self, task_id: str, idempotency_key: str) -> bool:
        state = self.states.get(task_id)
        return bool(state and idempotency_key in state.idempotency_keys)

    def refresh_after_same_lease_renewals(
        self, task_id: str, before: TaskState, *, pending_event: str = ""
    ) -> bool:
        """Refresh and prove the suffix cannot invalidate this pending write.

        A runner validates its lease and then appends through a broker CAS.  A
        heartbeat may legitimately renew that *same* lease between those two
        operations.  Comparing only the projected status/lease id is not
        sufficient: progress, evidence and other meaningful events can leave
        both fields unchanged.  Prove the exact task-local suffix instead.

        This method does not retry anything.  It refreshes once and returns
        true only for same-lease renewals, child links, or (for start ACKs only)
        running activity without questions or input acknowledgements;
        the engine must then revalidate that the refreshed lease is still live
        before each bounded CAS retry.
        """
        # This helper runs only after the authoritative broker rejected a CAS.
        # Its sole safe answer on an old/malformed response, a transport error,
        # or any projection surprise is ``False`` so the engine re-raises that
        # original conflict.  Cache both fence fields before crossing the
        # refresh boundary; never dereference the stale projection afterwards.
        try:
            old_lease = before.lease
            if not isinstance(old_lease, dict):
                return False
            old_lease_id = old_lease.get("lease_id")
            old_lease_owner = old_lease.get("lease_owner")
            if not isinstance(old_lease_id, str) or not isinstance(
                old_lease_owner, str
            ):
                return False
            old_count = before.event_count
            old_status = before.status
            old_attempt = before.attempt
            self.refresh()
            current = self.states.get(task_id)
            current_lease = current.lease if current is not None else None
            if (
                current is None
                or not isinstance(current_lease, dict)
                or current.status != old_status
                or current.attempt != old_attempt
                or current.event_count <= old_count
                or current_lease.get("lease_id") != old_lease_id
                or current_lease.get("lease_owner") != old_lease_owner
            ):
                return False
            # self.records is the client's recent verified window. It must
            # reach back past the task's last known event, or the suffix
            # cannot be proven complete and the CAS conflict stands.
            if not self.records or self.records[0]["seq"] > before.last_seq + 1:
                return False
            suffix = [
                record for record in self.records
                if record["task_id"] == task_id and record["seq"] > before.last_seq
            ]
            if len(suffix) != current.event_count - old_count:
                return False
            return bool(suffix) and all(
                _is_benign_concurrent_record(
                    record, old_lease_id, task_id,
                    pending_event=pending_event, attempt=old_attempt,
                )
                for record in suffix
            )
        except Exception:
            # Never convert a rejected CAS into acceptance merely because a
            # rolling broker/client pair disagrees about response shape.
            return False

    def append(
        self,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        *,
        recorded_at: str | None = None,
        queue_after_approval: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if not self.exclusive:
            raise AiLinkError("append requires an exclusive control transaction")
        if recorded_at is not None:
            raise AiLinkError("the control service, not its client, assigns recorded_at")
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"invalid task id: {task_id}")
        validate_idempotency_key(idempotency_key)
        record = self.ledger.backend.append(
            event=event,
            task_id=task_id,
            payload=payload,
            idempotency_key=idempotency_key,
            expected=expected_state(self.states.get(task_id)),
            **({"queue_after_approval": queue_after_approval}
               if queue_after_approval is not None and isinstance(self.ledger.backend, BrokerBackend)
               else {}),
        )
        self.refresh()
        return record


class ControlLedger:
    """Ledger-compatible facade backed by the separate control service.

    It keeps the verified projection plus a bounded window of the newest
    verified records (``TAIL_WINDOW``), never the whole journal.
    """

    def __init__(self, backend: ControlBackend) -> None:
        self.backend = backend
        self._records: list[dict[str, Any]] | None = None
        self._states: dict[str, TaskState] | None = None
        self._head_seq = 0
        self._head_sha = ZERO_HASH
        self._first_seq = 1
        self._lock = threading.RLock()

    @contextmanager
    def transaction(self, exclusive: bool = False) -> Iterator[ControlTransaction]:
        yield ControlTransaction(self, exclusive)

    def read_verified(self) -> list[dict[str, Any]]:
        """The whole verified journal, fetched on demand (diagnostics, tests)."""
        try:
            records = self.backend.records()
        except SegmentChanged:
            records = self.backend.records()
        verified = self._verify_records(records, segment_start(records[0]) if records else 1, ZERO_HASH)
        project(verified)
        return verified

    def task_events(self, task_id: str, since_seq: int, limit: int) -> list[dict[str, Any]]:
        """Verified events of one task after ``since_seq``, oldest first."""
        with self._lock:
            for attempt in range(2):
                window, _states = self._read_snapshot()
                logical = list(task_history(window))
                if (not window or window[0]["seq"] == self._first_seq
                        or (logical and logical[0]["seq"] <= since_seq + 1)):
                    source = logical
                    break
                # An older logical cursor may precede the checkpoint. In that
                # case the broker serves the segment starting at the checkpoint.
                try:
                    fetched = self.backend.records(since=since_seq)
                except SegmentChanged:
                    if attempt:
                        raise
                    continue
                if not fetched:
                    raise AiLinkError("control history ended before the verified window")
                start = (segment_start(fetched[0]) if fetched[0]["event"] == "ledger_checkpoint"
                         else since_seq + 1)
                first_hash = ZERO_HASH if fetched[0]["event"] == "ledger_checkpoint" else fetched[0]["previous_record_sha256"]
                verified = self._verify_records(fetched, start, first_hash)
                joint = next((r for r in verified if r["seq"] == window[0]["seq"]), None)
                if joint is None or joint["record_sha256"] != window[0]["record_sha256"]:
                    if attempt == 0 and fetched[0]["event"] == "ledger_checkpoint" and start > self._head_seq:
                        continue
                    raise AiLinkError("fetched control history does not join the verified window")
                # The joint authenticates the fetched prefix. The separately
                # fetched suffix may already belong to a newer head and has
                # not passed the cached projection's transition checks.
                prefix = [r for r in verified if r["seq"] < window[0]["seq"]]
                source = list(task_history([*prefix, *window]))
                break
            return [r for r in source if r["task_id"] == task_id and r["seq"] > since_seq][:limit]

    def _read_snapshot(self) -> tuple[list[dict[str, Any]], dict[str, TaskState]]:
        """Return the full verified history and its cached projection.

        A cached client rereads only from its own head record (the anchor).
        The anchor's hash covers the whole chain before it, so an unchanged
        anchor proves the cached prefix is still the authority's prefix and
        only the suffix needs verifying.  A missing or different anchor means
        the journal was rolled back or replaced: drop the cache and verify the
        whole history again. Incremental verification avoids locking the
        authority for a full read on each refresh.
        """
        with self._lock:
            if self._records is None:
                received = None
            else:
                try:
                    received = self.backend.records(since=max(self._head_seq - 1, 0))
                except SegmentChanged:
                    received = None
            try:
                if received is None or not self._anchor_matches(received):
                    old_head = self._head_seq, self._head_sha
                    self._clear_cache()
                    try:
                        self._load_full(old_head)
                    except SegmentChanged:
                        self._load_full(old_head)
                else:
                    self._load_tail(received[1:] if self._head_seq else received)
            except Exception:
                self._clear_cache()
                raise
            assert self._records is not None and self._states is not None
            return self._records, self._states

    @staticmethod
    def _verify_records(
        records: list[dict[str, Any]], start_seq: int, previous: str
    ) -> list[dict[str, Any]]:
        logical: list[dict[str, Any]] = []
        for expected, received in enumerate(records, start_seq):
            if not isinstance(received, dict):
                raise AiLinkError(f"control record {expected} is not an object")
            record = {
                key: value
                for key, value in received.items()
                if key not in ("peer_uid", "peer_role")
            }
            if record.get("seq") != expected:
                raise AiLinkError(f"control record sequence gap at {expected}")
            if record.get("previous_record_sha256") != previous:
                raise AiLinkError(f"control record chain mismatch at {expected}")
            signature = record.get("record_sha256")
            unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
            validate_record_shape(unsigned, historical=True)
            if signature != hash_object(unsigned):
                raise AiLinkError(f"control record hash mismatch at {expected}")
            logical.append(record)
            previous = str(signature)
        return logical

    def _anchor_matches(self, received: list[dict[str, Any]]) -> bool:
        if not self._head_seq:
            return not received or received[0].get("event") != "ledger_checkpoint"
        anchor = received[0] if received else None
        return (
            isinstance(anchor, dict)
            and anchor.get("seq") == self._head_seq
            and anchor.get("record_sha256") == self._head_sha
        )

    def _load_full(self, old_head: tuple[int, str]) -> None:
        pages = getattr(self.backend, "record_pages", None)
        source = pages() if pages is not None else iter([self.backend.records()])
        window: deque[dict[str, Any]] = deque(maxlen=TAIL_WINDOW)
        head = {"seq": 0, "sha": ZERO_HASH}

        def verified() -> Iterator[dict[str, Any]]:
            for page in source:
                if page and not head["seq"]:
                    first = page[0]
                    self._first_seq = segment_start(first)
                    if (first["event"] == "ledger_checkpoint"
                            and first["payload"]["old_seq"] == old_head[0]
                            and first["payload"].get("old_head") != old_head[1]):
                        raise AiLinkError("control checkpoint refers to a different verified head")
                    head["seq"] = self._first_seq - 1
                for record in self._verify_records(page, head["seq"] + 1, head["sha"]):
                    head["seq"], head["sha"] = record["seq"], record["record_sha256"]
                    window.append(record)
                    yield record

        states = project(verified())
        self._records = list(window)
        self._states = states
        self._head_seq = head["seq"]
        self._head_sha = head["sha"]

    def _load_tail(self, received: list[dict[str, Any]]) -> None:
        assert self._records is not None and self._states is not None
        tail = self._verify_records(
            received, self._head_seq + 1, self._head_sha,
        )
        if not tail:
            return
        states = extend_projection(self._states, tail)
        self._records = [*self._records, *tail][-TAIL_WINDOW:]
        self._states = states
        self._head_seq = tail[-1]["seq"]
        self._head_sha = tail[-1]["record_sha256"]

    def _clear_cache(self) -> None:
        self._records = None
        self._states = None
        self._head_seq = 0
        self._head_sha = ZERO_HASH
        self._first_seq = 1

    def digest(self) -> dict[str, Any]:
        with self._lock:
            _window, states = self._read_snapshot()
            return {"records": self._head_seq - self._first_seq + 1, "head_sha256": self._head_sha, "tasks": len(states)}


def expected_state(state: TaskState | None) -> dict[str, Any]:
    """The compare-and-swap token for one projected task state."""
    return {
        "event_count": state.event_count if state is not None else 0,
        "status": state.status if state is not None else None,
        "lease_id": (
            state.lease.get("lease_id") if state is not None and state.lease else None
        ),
        "lease_expires_at": (
            state.lease.get("expires_at") if state is not None and state.lease else None
        ),
    }


#: Task-local events that a *running* task legitimately causes while it is
#: writing its own result, and which change neither its status, its lease nor
#: its attempt.  `task_child_linked` is appended to the parent when that parent
#: delegates: the executor asks for a child, the control plane records the link,
#: and the executor's own in-flight result then loses its CAS against a snapshot
#: the executor itself invalidated.  Refusing that retry would fail the parent
#: even though nobody else touched it.
BENIGN_CONCURRENT_EVENTS = frozenset({"task_child_linked"})


def _is_benign_concurrent_record(
    record: dict[str, Any], lease_id: str, task_id: str,
    *, pending_event: str = "", attempt: int | None = None,
) -> bool:
    """True when one intervening record cannot invalidate the pending write.

    Nothing is accepted on the strength of its event name alone: a child link
    must carry a well-formed child id that is not this task, and a renewal must
    name this exact lease. Anything else keeps the rejected CAS.
    """
    event = record.get("event")
    payload = record.get("payload")
    if event == "task_live_updated":
        # Start acknowledgements may race observational activity from that
        # very provider. Questions and delivery ACKs are never observational.
        return (
            pending_event in {"prompt_delivered", "prompt_accepted"}
            and isinstance(payload, dict)
            and type(payload.get("attempt")) is int
            and payload["attempt"] == attempt
            and payload.get("phase") == "running"
            and payload.get("questions", []) == []
            and payload.get("deliveries") == {}
            and payload.get("answer_ids", []) == []
        )
    if event == "lease_renewed":
        return isinstance(payload, dict) and payload.get("lease_id") == lease_id
    if event not in BENIGN_CONCURRENT_EVENTS:
        return False
    if not isinstance(payload, dict):
        return False
    child = payload.get("child_task_id")
    return (
        isinstance(child, str)
        and bool(TASK_ID_RE.fullmatch(child))
        and child != task_id
    )


def backend_for(
    config: dict[str, Any], ledger: Ledger, role: str = UNRESTRICTED
) -> ControlBackend:
    """Build the backend the installed configuration asks for."""
    name = config.get("backend", "local-ledger")
    if name == "local-ledger":
        return LocalLedgerBackend(ledger, role=role)
    if name == "broker":
        socket_path = config.get("socket")
        if not socket_path:
            raise AiLinkError("config.control.socket is required for the broker backend")
        return BrokerBackend(socket_path, role=role)
    if name == "agent-only":
        # Not a broken install: this session is a managed agent, and owner
        # control operations (approve, answer, retry, cancel) are deliberately
        # unavailable to it. Saying so stops an agent from retrying a command
        # it must never perform, and tells it what to do instead.
        raise AiLinkError(
            "this is an agent session: owner control operations are not "
            "available here. Agent submissions carry their own standing "
            "authorization and queue after the target preflight; a question "
            "that needs an owner decision has to reach the owner"
        )
    raise AiLinkError(f"unknown control backend: {name!r}")
