"""Central owner RPC semantics.

The forced-SSH gateway authenticates exact bytes.  This module is the coordinator-local
authority adapter behind it: it validates the gateway's bounded AF_UNIX frame,
serializes every mutation by ``request_id``, applies owner actions through the
broker-backed :class:`Engine`, and publishes an exact durable response receipt.

There is deliberately no network listener and no direct ledger write here.
The kernel peer UID and the broker role map are both required: the former says
who may call this socket, the latter still decides which events may be written.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .blobstore import RETENTION_EXPIRED, BlobClient, RequestReceiptStore
from .core_profile import COORDINATOR
from .errors import AiLinkError, ConflictError, ForbiddenError, UnavailableError, UsageError
from .gitpreflight import Check, PreflightReport
from .kz_capability import DELEGATED_MAX_ATTEMPTS as DEFAULT_MAX_ATTEMPTS
from .kz_capability import DELEGATED_PRIORITY as DEFAULT_PRIORITY
from .lanes import lane_for
from .owner_protocol import (
    MAX_HANDOFF_BODY_BYTES,
    MAX_HEADER_BYTES,
    MAX_RESPONSE_BODY_BYTES,
    MUTATIONS,
    NODE_MUTATIONS,
    NODE_OBSERVATIONS,
    OPERATIONS,
    OWNER_AUTHORITY,
    READS,
    REQUEST_ID_RE,
)
from .util import (
    HEX64_RE,
    canonical_json,
    check_int,
    check_keys,
    check_text,
    sha256,
)


SCHEMA_VERSION = 1
MAX_BACKEND_HEADER_BYTES = MAX_HEADER_BYTES
MAX_LIST_TASKS = 500
MAX_WATCH_EVENTS = 512
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
RECOVERY_CLAIM_CONTENT_TYPE = "application/vnd.ai-link.recovery-claim+json"


if TYPE_CHECKING:
    from .engine import Engine


@dataclass(frozen=True)
class BackendRequest:
    request_id: str
    request_sha256: str
    operation: str
    recovery_only: bool
    recovery_probe: bool
    args: dict[str, Any]
    body_storage: str
    body_sha256: str
    body_bytes: int
    content_type: str
    body: bytes


@dataclass(frozen=True)
class BackendResponse:
    request_id: str
    ok: bool
    code: int
    error: str | None
    body: bytes
    content_type: str = "application/json"

    def frame(self) -> bytes:
        if len(self.body) > MAX_RESPONSE_BODY_BYTES:
            raise AiLinkError("owner backend response exceeds its bound")
        header = {
            "schema_version": SCHEMA_VERSION,
            "request_id": self.request_id,
            "ok": self.ok,
            "code": self.code,
            "error": self.error,
            "body": {
                "sha256": sha256(self.body),
                "bytes": len(self.body),
                "content_type": self.content_type,
            },
        }
        return canonical_json(header) + b"\n" + self.body


def parse_backend_request(header_raw: bytes, body: bytes) -> BackendRequest:
    """Strictly parse the already-authenticated gateway frame."""
    if not header_raw or len(header_raw) > MAX_BACKEND_HEADER_BYTES:
        raise AiLinkError("owner backend header is empty or oversized")
    try:
        value = json.loads(header_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("owner backend header is not UTF-8 JSON") from error
    fields = {
        "schema_version",
        "request_id",
        "request_sha256",
        "operation",
        "recovery_only",
        "recovery_probe",
        "args",
        "body_storage",
        "body",
        "wire_bytes",
    }
    check_keys(value, "owner backend request", fields)
    if canonical_json(value) != header_raw:
        raise AiLinkError("owner backend request is not canonical JSON")
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError("owner backend request version is unsupported")
    if not isinstance(value["request_id"], str) or not REQUEST_ID_RE.fullmatch(value["request_id"]):
        raise AiLinkError("owner backend request id is malformed")
    if not isinstance(value["request_sha256"], str) or not HEX64_RE.fullmatch(
        value["request_sha256"]
    ):
        raise AiLinkError("owner backend request fingerprint is malformed")
    if value["operation"] not in OPERATIONS:
        raise AiLinkError("owner backend operation is unknown")
    if not isinstance(value["recovery_only"], bool):
        raise AiLinkError("owner backend recovery_only is not boolean")
    if not isinstance(value["recovery_probe"], bool):
        raise AiLinkError("owner backend recovery_probe is not boolean")
    if value["operation"] in READS and (value["recovery_only"] or value["recovery_probe"]):
        raise AiLinkError("read operations cannot use mutation recovery")
    if value["recovery_probe"] and not (
        value["recovery_only"] and value["operation"] == "upload_handoff"
    ):
        raise AiLinkError("recovery probe is restricted to expired handoff upload")
    if not isinstance(value["args"], dict):
        raise AiLinkError("owner backend args must be an object")
    if value["body_storage"] not in {"none", "inline", "cas"}:
        raise AiLinkError("owner backend body storage is invalid")
    body_spec = value["body"]
    check_keys(body_spec, "owner backend body", {"sha256", "bytes", "content_type"})
    if not isinstance(body_spec["sha256"], str) or not HEX64_RE.fullmatch(body_spec["sha256"]):
        raise AiLinkError("owner backend body digest is malformed")
    check_int(
        body_spec["bytes"],
        "owner backend body.bytes",
        minimum=0,
        maximum=MAX_HANDOFF_BODY_BYTES,
    )
    check_text(body_spec["content_type"], "owner backend body.content_type", max_bytes=128)
    check_int(
        value["wire_bytes"],
        "owner backend wire_bytes",
        minimum=0,
        maximum=MAX_HANDOFF_BODY_BYTES,
    )
    expected_wire = body_spec["bytes"] if value["body_storage"] == "inline" else 0
    if value["wire_bytes"] != expected_wire or len(body) != expected_wire:
        raise AiLinkError("owner backend body length does not match its storage contract")
    if value["body_storage"] == "inline" and sha256(body) != body_spec["sha256"]:
        raise AiLinkError("owner backend inline body hash is wrong")
    if value["body_storage"] == "none" and body_spec["bytes"] != 0:
        raise AiLinkError("owner backend body-less request declared bytes")
    if value["operation"] == "submit_draft" and value["body_storage"] != "inline":
        raise AiLinkError(f"{value['operation']} must arrive inline")
    if value["operation"] == "node_stage" and value["body_storage"] != "inline":
        raise AiLinkError("node_stage must arrive inline")
    if value["operation"] == "upload_handoff" and value["body_storage"] != "cas":
        raise AiLinkError("upload_handoff must arrive as a validated CAS reference")
    if value["operation"] not in {"submit_draft", "upload_handoff", "node_stage"} and value["body_storage"] != "none":
        raise AiLinkError("this owner operation does not accept body storage")
    return BackendRequest(
        request_id=value["request_id"],
        request_sha256=value["request_sha256"],
        operation=value["operation"],
        recovery_only=value["recovery_only"],
        recovery_probe=value["recovery_probe"],
        args=dict(value["args"]),
        body_storage=value["body_storage"],
        body_sha256=body_spec["sha256"],
        body_bytes=body_spec["bytes"],
        content_type=body_spec["content_type"],
        body=body,
    )


class OwnerBackend:
    """One central owner authority, independent from any laptop lifetime."""

    def __init__(
        self,
        engine: Engine,
        *,
        receipts: RequestReceiptStore,
        blobs: BlobClient | None = None,
        claims: RequestReceiptStore | None = None,
    ) -> None:
        self.engine = engine
        self.receipts = receipts
        # Bind request_id to the authenticated signed-frame fingerprint before
        # the broker mutation.  Response publication is a later durable step;
        # this separate claim makes a crash in between replay-safe without ever
        # allowing the same id to name different bytes.
        self.claims = claims or RequestReceiptStore(receipts.root / "claims")
        self.blobs = blobs or BlobClient()

    def handle(self, request: BackendRequest) -> bytes:
        if request.operation in READS:
            # The gateway has already verified the fresh HMAC frame and this
            # AF_UNIX peer is the owner principal.  Pure reads have no central
            # decision to recover, so persisting claims/receipts would only
            # create an unbounded watch/status leak.
            try:
                return self._dispatch(request).frame()
            except Exception as error:
                return self._failure(request.request_id, error).frame()

        with self.receipts.lock(request.request_id):
            try:
                claimed = self.claims.lookup(request.request_id, request.request_sha256)
                previous = self.receipts.lookup(request.request_id, request.request_sha256)
            except ConflictError as error:
                return self._failure(request.request_id, error).frame()
            if previous is not None:
                # An old ownerd could cache a successful response at the
                # intermediate "approved" state. Keep the signed response
                # immutable, but finish its exact missing queue transition.
                if request.operation == "approve" and not request.recovery_probe:
                    header, _, body = previous.response.partition(b"\n")
                    if json.loads(header)["ok"] and json.loads(body)["status"] == "approved":
                        try:
                            self._resume_approval(request, self.engine.task(request.args["task_id"]))
                        except AiLinkError as error:
                            return self._failure(request.request_id, error).frame()
                return previous.response
            if request.recovery_only and claimed is None:
                # An expired request may reconstruct only a decision whose
                # exact fingerprint reached this authority while fresh.  Do
                # not create a claim, receipt or broker event here.
                return self._failure(
                    request.request_id,
                    UsageError("expired owner mutation has no durable backend claim"),
                ).frame()
            if request.recovery_probe:
                # This is only proof that an exact immutable claim already
                # exists.  Do not touch blobd, broker authority or receipts.
                return BackendResponse(
                    request_id=request.request_id,
                    ok=True,
                    code=0,
                    error=None,
                    body=canonical_json(
                        {"request_sha256": request.request_sha256}
                    ),
                    content_type=RECOVERY_CLAIM_CONTENT_TYPE,
                ).frame()
            if claimed is None:
                self.claims.remember(
                    request.request_id, request.request_sha256, b"claimed"
                )
            try:
                response = self._dispatch(request)
            except Exception as error:  # one bad request never kills ownerd
                response = self._failure(request.request_id, error)
            frame = response.frame()
            if response.code != UnavailableError.exit_code:
                self.receipts.remember_locked(
                    request.request_id, request.request_sha256, frame
                )
            return frame

    def _dispatch(self, request: BackendRequest) -> BackendResponse:
        operation = request.operation
        args = request.args
        if operation == "ping":
            return self._json(request, {"pong": True, "authority": OWNER_AUTHORITY, "operations": ["tell", "messages", "interrupt"]})
        if operation == "submit_draft":
            return self._submit(request)
        if operation in {"approve", "answer", "cancel", "retry", "cleanup_retry", "salvage"}:
            return self._mutate_task(request)
        if operation == "accept_result":
            from .state import has_result
            state = self.engine.task(args["task_id"])
            result_id = args["result_id"]
            if not has_result(state, result_id):
                raise UsageError("result id does not belong to this task")
            if result_id not in state.accepted_results:
                self.engine.control.append(
                    event="result_accepted", task_id=state.task_id,
                    payload={"result_id": result_id, "accepted_by": "owner"},
                    idempotency_key=f"accept:{result_id}",
                )
            return self._json(request, {"task_id": state.task_id, "result_id": result_id, "accepted": True})
        if operation == "upload_handoff":
            return self._upload_handoff(request)
        if operation == "status":
            return self._json(request, _owner_summary(self.engine.task(args["task_id"])))
        if operation == "messages":
            state = self.engine.task(args["task_id"])
            from .task_inputs import task_messages
            return self._json(request, task_messages(state))
        if operation in {"tell", "interrupt"}:
            state = self.engine.tell(args["task_id"], args.get("text", "Interrupt active turn"), request_id=request.request_id, operation=operation)
            return self._json(request, {"task_id": state.task_id, "request_id": request.request_id,
                "status": "saved", "message": state.inputs[request.request_id]})
        if operation == "children":
            return self._json(
                request,
                {
                    "task_id": args["task_id"],
                    "children": [
                        state.summary()
                        for state in self.engine.children(
                            args["task_id"], recursive=args["recursive"]
                        )
                    ],
                },
            )
        if operation == "cleanup_blocked":
            return self._json(request, self._cleanup_blocked(args.get("after", "")))
        if operation == "list":
            return self._json(request, self._list(args))
        if operation == "queue":
            return self._json(request, self._queue(args.get("lane")))
        if operation == "lanes":
            return self._json(request, self._lanes())
        if operation == "watch":
            return self._json(request, self._watch(args))
        if operation == "get":
            return self._json(
                request, self.engine.load_result(args["task_id"], args.get("attempt"), dot_refresh=True)
            )
        if operation == "artifacts":
            return self._json(request, self._artifacts(args))
        if operation == "artifact":
            return self._artifact(request)
        if operation in NODE_MUTATIONS | NODE_OBSERVATIONS:
            return self._node_mutation(request)
        if operation == "node_list":
            return self._json(request, self._node_admin().listing())
        if operation == "node_status":
            return self._json(request, self._node_admin().status(args["node_id"]))
        if operation == "node_topology":
            return self._json(request, self.engine.topology.live().describe())
        if operation == "receipt":
            target = self.receipts.get(args["request_id"])
            return self._json(
                request,
                {
                    "available": target is not None,
                    "request_id": args["request_id"],
                    "request_sha256": target.request_sha256 if target else None,
                    "response_sha256": sha256(target.response) if target else None,
                },
            )
        raise UsageError(f"owner operation is not implemented: {operation}")

    def _submit(self, request: BackendRequest) -> BackendResponse:
        try:
            envelope = json.loads(request.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:  # protocol already checked, defence-in-depth
            raise UsageError("submit draft is not UTF-8 JSON") from error
        if canonical_json(envelope) != request.body:
            raise UsageError("submit draft is not canonical JSON")
        draft = dict(envelope["draft"])
        source = envelope["source_preflight"]
        if source["report"]["host"] != draft["source_host"]:
            raise ConflictError("source preflight is bound to a different host")
        source_report = _source_preflight(source["report"])
        canonical_repo = self.engine.registry.canonical_name(draft["repo"])
        if source_report.facts.get("repo") != draft["repo"]:
            raise ConflictError("source preflight repo differs from the signed draft")
        if canonical_repo != draft["repo"]:
            draft["repo"] = canonical_repo
        task_id = _task_id_for_request(request.request_id)
        optional: dict[str, Any] = {
            "scope": draft.get("scope", ()),
            "memory_policy": draft.get("memory_policy"),
            "parent_task_id": draft.get("parent_task_id"),
            "priority": draft.get("priority", DEFAULT_PRIORITY),
            "max_attempts": draft.get("max_attempts", DEFAULT_MAX_ATTEMPTS),
            "provider_policy": draft.get("provider_policy"),
            "fallback_lanes": draft.get("fallback_lanes", ()),
        }
        if draft.get("execution_profile") not in (None, "packet-review"):
            optional["execution_profile"] = draft["execution_profile"]
        if "model" in draft:
            optional["model"] = draft["model"]
        if "node_execution_profile" in draft:
            optional["node_execution_profile"] = draft["node_execution_profile"]
        if "test_policy" in draft:
            optional["test_policy"] = draft["test_policy"]
        if request.args.get("delegate_authorize"):
            if request.args["run_when_preflight_passes"]:
                raise UsageError(
                    "delegated authorization cannot be combined with owner preauthorization"
                )
            if not self.engine.delegated_implement_shape(
                mode=str(draft["mode"]),
                source_agent=str(draft.get("source_agent") or ""),
                source_host=str(draft["source_host"]),
                target_agent=str(draft["target_agent"]),
                target_host=str(draft["target_host"]),
                lane=draft.get("lane"),
                fallback_lanes=draft.get("fallback_lanes") or (),
                priority=int(draft.get("priority", DEFAULT_PRIORITY)),
                max_attempts=int(draft.get("max_attempts", DEFAULT_MAX_ATTEMPTS)),
                provider_policy=draft.get("provider_policy"),
                memory_policy=draft.get("memory_policy"),
                dedupe_key=request.args.get("dedupe_key"),
            ):
                raise ConflictError(
                    "delegated authorization is limited to the fixed "
                    "implementation contract from coordinator Claude to macOS Codex"
                )
            parent_task_id = draft.get("parent_task_id")
            if parent_task_id is not None:
                parent = self.engine.task(str(parent_task_id))
                if (
                    parent.packet["repo"] != canonical_repo
                    or parent.packet["target_agent"] != "claude"
                    or parent.packet["target_host"] != COORDINATOR
                ):
                    raise ConflictError(
                        "delegated authorization parent must be the exact "
                        "Claude task on the coordinator for this repository"
                    )
        # ownerd is an authority, not an executor.  It has neither project
        # checkout access nor SSH/provider credentials.  The source report is
        # durable provenance only; the runner obtains a separate target receipt
        # before it may move the task to awaiting_approval.
        kind = self.engine.topology.kind(
            draft.get("lane") or lane_for(draft["target_agent"], draft["target_host"])
        )
        outcome = self.engine.prepare(
            mode=draft["mode"],
            repo=draft["repo"],
            target_host=draft["target_host"],
            base_sha=draft["base_sha"],
            prompt=draft["prompt"],
            source_agent=draft.get("source_agent", "owner"),
            source_host=draft["source_host"],
            target_agent=draft["target_agent"],
            lane=draft.get("lane"),
            dedupe_key=request.args.get("dedupe_key"),
            task_id=task_id,
            source_preflight=source_report,
            handoff_expected_sha256=draft.get("handoff_expected_sha256"),
            idempotency_prefix=_request_key(request.request_id),
            delegate_authorize_request_id=(
                request.request_id if request.args.get("delegate_authorize") else None
            ),
            delegation_origin=(
                "owner"
                if draft.get("parent_task_id") is None
                and not request.args.get("delegate_authorize")
                and not kind.refuses_delegation_authority()
                and not kind.owner_read_only()
                else None
            ),
            **optional,
        )
        state = outcome.task
        if request.args["run_when_preflight_passes"]:
            authorize = getattr(self.engine, "authorize_when_ready", None)
            if authorize is None:
                raise UnavailableError(
                    "this owner backend build has no durable preauthorization lifecycle"
                )
            state = authorize(
                state.task_id,
                state.packet_sha256,
                request_id=request.request_id,
                priority=state.priority,
            )
        return self._json(
            request,
            {
                **outcome.to_json(),
                "status": state.status,
                "packet_sha256": state.packet_sha256,
                "phase": _task_phase(state),
                "source_preflight_sha256": source["report_sha256"],
                "source_preflight": state.preflight,
                "target_preflight": state.target_preflight,
                "run_when_preflight_passes": bool(
                    request.args["run_when_preflight_passes"]
                ),
                "delegate_authorize": bool(request.args.get("delegate_authorize")),
                "run_authorization": state.run_authorization,
            },
        )

    def _resume_approval(self, request: BackendRequest, state):
        prefix = _request_key(request.request_id)
        if (state.status == "approved" and f"{prefix}:approve" in state.idempotency_keys
                and f"{prefix}:queue" not in state.idempotency_keys):
            return self.engine.approve(
                state.task_id, request.args["packet_sha256"], channel="cli",
                idempotency_prefix=prefix,
            ).task
        return state

    def _mutate_task(self, request: BackendRequest) -> BackendResponse:
        args = request.args
        prefix = _request_key(request.request_id)
        state = self.engine.task(args["task_id"])
        replay_keys = {
            "approve": {f"{prefix}:approve", f"{prefix}:queue"},
            "answer": {f"{prefix}:answer"},
            "cancel": {f"{prefix}:cancel"},
            "retry": {f"{prefix}:retry", f"{prefix}:retry-request"},
            "cleanup_retry": {f"{prefix}:cleanup-retry"},
            "salvage": {f"salvage:{prefix}"},
        }[request.operation]
        if state.idempotency_keys.intersection(replay_keys):
            if request.operation == "approve":
                state = self._resume_approval(request, state)
            elif request.operation == "retry":
                state = self.engine.retry(
                    state.task_id,
                    args["reason"],
                    idempotency_prefix=prefix,
                ).task
            return self._json(request, state.summary())
        state = self._cas(args)
        if request.operation == "approve":
            outcome = self.engine.approve(
                state.task_id,
                args["packet_sha256"],
                channel="cli",
                idempotency_prefix=prefix,
            )
            payload = outcome.task.summary()
        elif request.operation == "answer":
            if args["question_id"] not in state.questions:
                raise ConflictError("answer question id is not open on this task")
            payload = self.engine.answer(
                state.task_id,
                args["question_id"],
                args["text"],
                idempotency_prefix=prefix,
            ).summary()
        elif request.operation in {"salvage", "cleanup_retry"}:
            operation = (self.engine.salvage_terminal_cleanup if request.operation == "salvage"
                         else self.engine.retry_terminal_cleanup)
            payload = operation(state.task_id, idempotency_prefix=prefix, expected_seq=args["expected_seq"]).summary()
        elif request.operation == "cancel":
            payload = self.engine.cancel(
                state.task_id, args["reason"], idempotency_prefix=prefix
            ).summary()
        else:
            retried = self.engine.retry(
                state.task_id,
                args["reason"],
                idempotency_prefix=prefix,
            )
            payload = retried.task.summary()
        return self._json(request, payload)

    def _upload_handoff(self, request: BackendRequest) -> BackendResponse:
        args = request.args
        state = self.engine.task(args["task_id"])
        if f"handoff:{request.request_id}" in state.idempotency_keys:
            return self._json(request, state.summary())
        self._cas(args)
        stat = self.blobs.stat(args["blob_sha256"], "handoff")
        if (
            not stat.ok
            or stat.sha256 != args["blob_sha256"]
            or stat.stored_bytes != request.body_bytes
        ):
            raise ConflictError("validated handoff CAS reference is missing or changed")
        accept = getattr(self.engine, "accept_handoff", None)
        if accept is None:
            raise UnavailableError("this owner backend build has no handoff lifecycle")
        result = accept(
            args["task_id"],
            packet_sha256=args["packet_sha256"],
            blob_sha256=args["blob_sha256"],
            blob_bytes=request.body_bytes,
            bundle_sha256=args["bundle_sha256"],
            tree_sha256=args["tree_sha256"],
            base_sha=args["base_sha"],
            checkpoint_sha256=args["checkpoint_sha256"],
            source_head_sha=args["source_head_sha"],
            source_branch=args["source_branch"],
            repository=args["repository"],
            request_id=request.request_id,
        )
        return self._json(
            request, result.summary() if hasattr(result, "summary") else dict(result)
        )

    # -- node lifecycle ---------------------------------------------------

    def _node_admin(self):
        """The owner-side node API, bound to the one authoritative log.

        Use the engine's active inventory generation and configured node state
        directory so lifecycle changes reach the log the scheduler reads.
        """
        from .nodes import NodeAdmin, NodeLog

        topology = self.engine.topology
        if topology.inventory is None:
            raise UsageError(
                "no node inventory generation is staged on this control plane; "
                "stage one with the node_stage owner operation before using node "
                "lifecycle commands"
            )
        state_dir = topology.node_state_dir or self.engine._node_state_dir()
        return NodeAdmin(topology.inventory, NodeLog(state_dir), actor="owner")

    def _node_mutation(self, request: BackendRequest) -> BackendResponse:
        if request.operation == "node_stage":
            return self._node_stage(request)
        result = self.engine.control.node_mutate(
            operation=request.operation,
            args=request.args,
            mutation_id=request.request_id,
            mutation_sha256=request.request_sha256,
        )
        return self._json(request, result)

    def _node_cas(self, admin, node_id: str, args: dict[str, Any], operation: str) -> None:
        """Refuse a decision typed against a listing that has since moved.

        The generation is checked for every operation, and the state and epoch
        for every operation that has a prior record.  A `None` expected state is
        the truthful shape for `node_enroll`, and it is checked too: an enroll
        that lands on an identity which already has a record is refused rather
        than raising "enrolled twice" from three layers down.
        """
        if args["expected_generation"] != admin.inventory.generation_id:
            raise ConflictError(
                "node request is stale: it names inventory generation "
                f"{args['expected_generation']}, and this control plane is running "
                f"{admin.inventory.generation_id}"
            )
        lifecycle = admin.lifecycles().get(node_id)
        actual_state = lifecycle.state if lifecycle is not None else None
        actual_epoch = lifecycle.authority_epoch if lifecycle is not None else None
        if args["expected_state"] != actual_state:
            raise ConflictError(
                f"node request is stale: expected {node_id} to be "
                f"{args['expected_state']!r}, it is {actual_state!r}"
            )
        if args["expected_epoch"] is not None and args["expected_epoch"] != actual_epoch:
            raise ConflictError(
                f"node request is stale: expected authority epoch "
                f"{args['expected_epoch']}, current {actual_epoch}"
            )

    def _node_stage(self, request: BackendRequest) -> BackendResponse:
        """Validate and retain one inventory generation on the control host.

        Staging is deliberately not activation: this writes the reviewed
        generation into the retained directory and reports what it would change.
        Activating it replaces the file the services read, which is a restart
        boundary and stays a root action performed by the installer tooling —
        an RPC that could swap the running generation under a live scheduler
        would be able to move every node at once with no restart to observe.
        """
        from .execution_routes import acceptance_problems
        from .identity_floor import advance_floor, bootstrap_floor, floor_digest
        from .inventory import parse_inventory
        from .lanes import LANES
        from .topology import compatibility_violations, project_lanes
        from .nodes import effective_nodes

        try:
            value = json.loads(request.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise UsageError("the staged inventory is not UTF-8 JSON") from error
        inventory = parse_inventory(value, source=f"owner-rpc:{request.request_id}")
        running = self.engine.topology.inventory
        records = []
        identity_problems: list[str] = []
        provisional_floor_sha256 = None
        lifecycle_head = "0" * 64
        if running is not None:
            from .nodes import NodeLog

            state_dir = (
                self.engine.topology.node_state_dir or self.engine._node_state_dir()
            )
            records = NodeLog(state_dir).read_verified()
            lifecycle_head = (
                str(records[-1]["record_sha256"]) if records else "0" * 64
            )
            floor = self.engine.topology.identity_floor or bootstrap_floor(
                running, records
            )
            try:
                provisional_floor_sha256 = floor_digest(
                    advance_floor(floor, running, inventory, records)
                )
            except AiLinkError as error:
                identity_problems.append(str(error))
        problems = [
            *compatibility_violations(project_lanes(effective_nodes(inventory))),
            *acceptance_problems(inventory, LANES),
            *identity_problems,
        ]
        if problems:
            raise ConflictError(
                "this inventory generation cannot be served end to end: "
                + "; ".join(problems)
            )
        if request.args["activate"]:
            raise UsageError(
                "activating a generation replaces the file every service reads and "
                "is a root action with a restart boundary; stage here, then run "
                "install/stage-inventory.py --activate on the control host"
            )
        return self._json(
            request,
            {
                "staged": True,
                "activated": False,
                # Retention is a root act performed by install/stage-inventory.py:
                # /etc/ai-link/inventory.d is root-owned so no service account can
                # add or replace a generation, and this authority deliberately has
                # no write there. What crosses the RPC is the verdict, plus the
                # digest an operator pins the retained artifact to.
                "retained_by": "install/stage-inventory.py --stage",
                "generation_id": inventory.generation_id,
                "content_sha256": inventory.content_sha256,
                "running_generation": self.engine.topology.generation_id,
                "lifecycle_head": lifecycle_head,
                "provisional_identity_floor_sha256": provisional_floor_sha256,
                "nodes": len(inventory.nodes),
            },
        )

    def _cas(self, args: dict[str, Any]) -> Any:
        state = self.engine.task(args["task_id"])
        if state.packet_sha256 != args["packet_sha256"]:
            raise ConflictError("owner request packet hash is stale")
        if state.last_seq != args["expected_seq"] or state.status != args["expected_status"]:
            raise ConflictError(
                "owner request state is stale: expected "
                f"{args['expected_status']}@{args['expected_seq']}, current "
                f"{state.status}@{state.last_seq}"
            )
        return state

    def _cleanup_blocked(self, after: str) -> dict[str, Any]:
        states = self.engine.snapshot()
        blocked = [
            state for task_id, state in sorted(states.items())
            if task_id > after and state.is_terminal and (state.terminal_cleanup or {}).get("state") == "blocked"
            and self.engine.cleanup_needs_owner(state)
        ]
        page = [
            {"task_id": state.task_id, "repo": state.repo, "lane": state.lane,
             "terminal_cleanup": state.terminal_cleanup}
            for state in blocked[:5]
        ]
        return {"tasks": page, "next_after": page[-1]["task_id"] if len(blocked) > len(page) else None}

    def _list(self, args: dict[str, Any]) -> list[dict[str, Any]]:
        states = sorted(self.engine.snapshot().values(), key=lambda item: item.created_at)
        if args.get("state"):
            states = [state for state in states if state.status == args["state"]]
        if args.get("lane"):
            states = [state for state in states if state.lane == args["lane"]]
        if not args.get("include_terminal", False):
            states = [state for state in states if not state.is_terminal]
        # Limit history, never outstanding decisions. Select older decisions
        # from the same snapshot so the bot can count and page without races.
        decisions = [
            state for state in states[:-MAX_LIST_TASKS]
            if state.status in {"awaiting_approval", "waiting"}
            or (state.status == "prepared" and state.mode != "dot" and not state.run_authorization)
            or state.open_questions()
        ]
        return [_owner_summary(state) for state in decisions + states[-MAX_LIST_TASKS:]]

    def _queue(self, lane: str | None) -> dict[str, list[dict[str, Any]]]:
        return {
            name: [
                {
                    "position": index,
                    "task_id": state.task_id,
                    "priority": state.priority,
                    "packet_sha256": state.packet_sha256,
                }
                for index, state in enumerate(states, 1)
            ]
            for name, states in self.engine.queue(lane).items()
        }

    def _lanes(self) -> list[dict[str, Any]]:
        from .broker import BrokerBackend
        from .scheduler import reported_transport_cooldowns

        states = list(self.engine.snapshot().values())
        cooldowns = self.engine.cooldowns()
        if isinstance(self.engine.control, BrokerBackend):
            transports = self.engine.control.ping().get("transport_cooldowns")
        else:
            transports = reported_transport_cooldowns(self.engine.store.root)
        return [
            {
                "lane": lane.name,
                "host": lane.host,
                "target_agent": lane.target_agent,
                "concurrency": None if self.engine._codex_on_darwin(lane.name) else lane.concurrency,
                "queued": sum(1 for state in states if state.lane == lane.name and state.status == "queued"),
                "in_flight": sum(
                    1
                    for state in states
                    if state.lane == lane.name and state.status in {"claimed", "running", "waiting"}
                ),
                "cooldown": cooldowns.get(lane.name),
                "transport_cooldown": (transports or {}).get(lane.host),
                "transport_diagnostics_available": transports is not None,
                "description": lane.description,
            }
            for lane in sorted(self.engine.topology.lanes.values(), key=lambda item: item.name)
        ]

    def _watch(self, args: dict[str, Any]) -> dict[str, Any]:
        deadline = time.monotonic() + args["timeout_seconds"]
        while True:
            ledger = self.engine.ledger
            if hasattr(ledger, "task_events"):  # control service: bounded window
                records = ledger.task_events(args["task_id"], args["since_seq"], MAX_WATCH_EVENTS)
            else:
                from .broker import task_history

                records = [
                    record for record in task_history(ledger.read_verified())
                    if record["task_id"] == args["task_id"] and record["seq"] > args["since_seq"]
                ][:MAX_WATCH_EVENTS]
            state = self.engine.task(args["task_id"])
            if records or state.is_terminal or state.status == "waiting" or time.monotonic() >= deadline:
                return {
                    "task": state.summary(),
                    "events": records,
                    "next_seq": records[-1]["seq"] if records else args["since_seq"],
                    "timed_out": not records and not state.is_terminal and state.status != "waiting",
                }
            time.sleep(0.2)

    def _result_payload(self, args: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        state = self.engine.task(args["task_id"])
        payload = state.results.get(args["result_id"])
        if payload is None:
            raise UsageError("result id does not belong to this task")
        return state, payload

    def _artifacts(self, args: dict[str, Any]) -> list[dict[str, Any]]:
        state, payload = self._result_payload(args)
        if args["result_id"] in getattr(state, "accepted_results", {}):
            return [{**artifact, "availability": "accepted; artifact bytes may have been cleaned"}
                    for artifact in payload["artifacts"]]
        if state.status == "cancelled":
            return [{**artifact, "availability": "cancelled; artifact bytes may have expired"}
                    for artifact in payload["artifacts"]]
        return list(payload["artifacts"])

    def _artifact(self, request: BackendRequest) -> BackendResponse:
        state, payload = self._result_payload(request.args)
        match = next(
            (
                artifact
                for artifact in payload["artifacts"]
                if artifact["path"] == request.args["path"]
            ),
            None,
        )
        if match is None:
            raise UsageError("artifact path is not part of this result")
        if "offset" in request.args:
            offset, length = request.args["offset"], request.args["length"]
            if offset + length > match["bytes"]:
                raise UsageError("artifact range exceeds the saved result size")
            blob = self.blobs.get_range(match["sha256"], offset, length)
            if not blob.ok and getattr(blob, "error", None) == RETENTION_EXPIRED:
                raise ConflictError(RETENTION_EXPIRED)
            if not blob.ok and blob.code == UnavailableError.exit_code:
                raise UnavailableError("artifact CAS service is unavailable")
            if (not blob.ok or blob.sha256 != match["sha256"]
                    or blob.stored_bytes != match["bytes"] or len(blob.body) != length):
                if request.args["result_id"] in getattr(state, "accepted_results", {}):
                    raise ConflictError("accepted result artifact is unavailable (cleaned or changed)")
                raise ConflictError("artifact CAS range is missing or changed")
        else:
            if match["bytes"] > MAX_ARTIFACT_BYTES:
                raise UsageError("large artifact requires ranged retrieval; update the client")
            blob = self.blobs.get(match["sha256"], "artifact")
            if not blob.ok and getattr(blob, "error", None) == RETENTION_EXPIRED:
                raise ConflictError(RETENTION_EXPIRED)
            if not blob.ok and blob.code == UnavailableError.exit_code:
                raise UnavailableError("artifact CAS service is unavailable")
            if not blob.ok or sha256(blob.body) != match["sha256"]:
                if request.args["result_id"] in getattr(state, "accepted_results", {}):
                    raise ConflictError("accepted result artifact is unavailable (cleaned or changed)")
                raise ConflictError("artifact CAS bytes are missing or changed")
        return BackendResponse(
            request.request_id,
            True,
            0,
            None,
            blob.body,
            "application/octet-stream",
        )

    @staticmethod
    def _json(request: BackendRequest, value: Any) -> BackendResponse:
        return BackendResponse(request.request_id, True, 0, None, canonical_json(value))

    @staticmethod
    def _failure(request_id: str, error: Exception) -> BackendResponse:
        if isinstance(error, AiLinkError):
            code, message = error.exit_code, str(error)
        else:
            code, message = 70, "internal owner backend error"
        return BackendResponse(request_id, False, code, message[:4096], b"")


def _task_id_for_request(request_id: str) -> str:
    # The task identity is a pure function of the authenticated request.  A
    # crash after broker commit but before RPC receipt therefore cannot create a
    # second task on exact retry.
    value = uuid.UUID(request_id.removeprefix("req-"))
    return f"task-{value}"


def _owner_summary(state):
    summary = state.summary()
    if state.mode == "dot" and state.status == "awaiting_approval":
        from .dot import signed_message

        summary.update(dot_message=signed_message(state.packet),
                       dot_category=state.packet["dot_category"])
    return summary


def _task_phase(state: Any) -> str:
    """A truthful bounded phase; never call queued work `preflighting`."""
    if state.status == "prepared":
        if state.target_preflight is None:
            return "preflighting"
        if state.packet.get("handoff_expected_sha256") and state.handoff is None:
            return "awaiting_handoff"
    if state.status == "awaiting_approval":
        return "awaiting_approval"
    if state.status in {"queued", "claimed", "running", "waiting", "cancelling"}:
        return state.status
    return "terminal" if state.is_terminal else state.status


def _request_key(request_id: str) -> str:
    return "owner:" + request_id.removeprefix("req-")


def _source_preflight(value: Any) -> PreflightReport:
    """Rebuild the signed source report without granting it target meaning."""
    check_keys(value, "source preflight", {"ok", "host", "checked_at", "checks", "facts"})
    if value["ok"] is not True:
        raise ConflictError("source preflight is not successful")
    host = check_text(value["host"], "source preflight.host", max_bytes=128)
    checked_at = check_text(
        value["checked_at"], "source preflight.checked_at", max_bytes=64
    )
    if not isinstance(value["checks"], list) or not 1 <= len(value["checks"]) <= 64:
        raise UsageError("source preflight checks are missing or oversized")
    checks: list[Check] = []
    for index, item in enumerate(value["checks"]):
        check_keys(item, f"source preflight.checks[{index}]", {"name", "ok", "detail"})
        if item["ok"] is not True:
            raise ConflictError("source preflight contains a failed check")
        checks.append(
            Check(
                check_text(item["name"], "source preflight check.name", max_bytes=128),
                True,
                check_text(
                    item["detail"],
                    "source preflight check.detail",
                    max_bytes=1024,
                    allow_empty=True,
                ),
            )
        )
    if not isinstance(value["facts"], dict):
        raise UsageError("source preflight facts must be an object")
    return PreflightReport(host, checks, dict(value["facts"]), checked_at)
