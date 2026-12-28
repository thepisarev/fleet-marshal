"""Projection of the append-only ledger into per-task state.

The projection is pure: it derives everything from ordered records and never
reads a mutable file. No JSON snapshot is authority; if a cache is ever added it
must be validated against this projection or thrown away.
"""

from __future__ import annotations

import copy
import datetime as dt
from dataclasses import dataclass, field
import re
from typing import Any, Iterable

from .compaction import SEGMENT_EVENTS, apply_segment_event, verified_segment
from .core_profile import CODEX_MAC, COORDINATOR
from .linux_node_catalog import LEGACY_HOST
from .errors import AiLinkError
from .events import EVENT_SPECS, TERMINAL_STATES
from .delegation import (
    MAC_CODEX,
    POLICY_ID as DELEGATION_POLICY_ID,
    root_id as delegation_root_id,
    validate_child as validate_delegated_child,
    validate_grant as validate_delegation_grant,
    grant_value as delegation_grant_value,
    changed_paths_within_scope,
)
from .lanes import lane_target
from .node_contract import profile_receipt_error
from .topology import recorded_kind

# A released/expired lease may block overlapping work for seven idle days.
# Historical waiting_question_expired records keep their original replay rule.
WAITING_INACTIVITY_LIMIT = dt.timedelta(days=7)
RUNNING_PROGRESS_LIMIT = dt.timedelta(hours=2)
LANE_SLOT_STATES = frozenset({"claimed", "running", "needs_finalize"})
EXECUTION_PROGRESS_EVENTS = frozenset({
    "task_claimed", "execution_started", "session_started", "prompt_delivered",
    "prompt_accepted", "task_live_updated", "answers_delivered",
    "worker_receipt_recorded", "evidence_receipt_recorded", "run_result_recorded", "dot_sent",
    "dot_wait_observed",
})
QUESTION_UNANSWERED = "question_unanswered"
QUESTION_CANCEL_NOTICE = "задача снята: вопрос остался без ответа: "

#: Which provider actually runs a lane, for status reporting.
from .util import display_title_from_prompt, parse_iso, session_display_name
from .util import hash_object, result_link_sha256, sha256


# Retain attempt data for seven full days after acceptance, failure or cancellation.
PRO_ATTEMPT_RETENTION = dt.timedelta(days=7)


# Published only after the transport verified the remote result. Older
# synthetic failure summaries also have a result_id but never this marker.
VERIFIED_PRO_STDOUT = b"[ai-link] verified remote Codex result; raw transport logs remain on the endpoint\n"
VERIFIED_PRO_STDOUT_SHA = sha256(VERIFIED_PRO_STDOUT)


def _recorded_kind(state, lane=None):
    """Kind of the executor a task's lane was admitted to, from ledger data only."""
    lane = state.lane if lane is None else lane
    return recorded_kind(lane, state.route_binding if lane == state.lane else None)


def pro_result_delivered(state, result):
    if not _recorded_kind(state, str(result.get("lane") or "")).codex_on_darwin():
        return False
    if (state.result or {}).get("result_id") == result.get("result_id") and state.status == "completed":
        return True
    return (result.get("blobs", {}).get("stdout") ==
            {"sha256": VERIFIED_PRO_STDOUT_SHA, "bytes": len(VERIFIED_PRO_STDOUT)}
            and any(item["path"] in {"executor-final.txt", "result.json", "result.patch",
                                     "preserved-work.patch", "rejected-result.patch"}
                    for item in result.get("artifacts", [])))


def pro_expiry_key(state):
    return f"pro-attempt-expiry:{state.attempt}"


def preserved_cleanup_refusal(detail: str) -> bool:
    return bool(re.fullmatch(
        r"terminal cleanup unavailable \(exit 69\): (?:traceback \.\.\. )?(?:ai-link-codex-task: )?"
        r"(?:refusing to clean up (?:Codex work awaiting finalization|preserved Codex work)"
        # Pro keeps an attempt whose result never reached the center; past
        # retention that is unfinished work too, and signed discard removes it.
        r"|retaining attempt with an unconfirmed result transfer); "
        r"owner salvage is required(?:: (?:ai-link|marshal) salvage .*| 69)?",
        detail,
    ))


def pro_work_discard_due(state, now):
    """Age from the terminal ledger event, independent of result acceptance."""
    if (not _recorded_kind(state).codex_on_darwin() or state.unfinished_transfers
            or (state.cancellation or {}).get("remote_state") == "unconfirmed"):
        return False
    if state.status == "completed":
        stamp = (state.result or {}).get("completed_at")
    elif state.status == "failed":
        if (state.failure or {}).get("stage") == "terminal-transfer":
            return False
        stamp = (state.failure or {}).get("failed_at")
    elif state.status == "cancelled":
        stamp = (state.cancellation or {}).get("cancelled_at")
    else:
        return False
    return bool(stamp and parse_iso(stamp) + PRO_ATTEMPT_RETENTION < now)


def pro_expiry_due(state, now):
    if not _recorded_kind(state).codex_on_darwin() or state.unfinished_transfers:
        return False
    if state.status == "completed":
        result_id = (state.result or {}).get("result_id")
        completed_at = state.result.get("completed_at") if state.result else None
        if not completed_at or parse_iso(completed_at) + PRO_ATTEMPT_RETENTION >= now:
            return False
        stamp = state.accepted_results.get(result_id, {}).get("accepted_at")
    elif state.status == "failed":
        stamp = (state.failure or {}).get("failed_at")
    elif state.status == "cancelled" and (state.cancellation or {}).get("remote_state") != "unconfirmed":
        stamp = (state.cancellation or {}).get("cancelled_at")
    else:
        return False
    return bool(stamp and parse_iso(stamp) + PRO_ATTEMPT_RETENTION < now)


def linux_cleanup_lane(state):
    """Identify the named project endpoints from immutable ledger fields."""
    target = lane_target(state.lane)
    if target is None or target != (state.packet.get("target_agent"), state.packet.get("target_host")):
        return False
    agent, host = target
    binding = state.route_binding or {}
    return (agent in {"claude", "codex"} and host not in {LEGACY_HOST, CODEX_MAC, COORDINATOR}
            and binding.get("profile", f"{agent}-linux") == f"{agent}-linux")


def terminal_cleanup_attempt(state):
    if (linux_cleanup_lane(state) and state.session is None
            and state.status in {"failed", "cancelled"} and state.attempt < state.max_attempts):
        # Exact base import occurs before claim, including when the reply is lost.
        return state.attempt + 1
    return state.attempt


def terminal_cleanup_binding(state):
    """Cleanup identity, not evidence that a provider ever started.

    Prepare can create a private tree before session_started. For that case
    use the immutable repository name as the opaque worktree binding; remote
    authority still rederives the actual project and payload from its registry.
    """
    if state.session is not None:
        return state.session
    if ((getattr(state, 'lane', None) == MAC_CODEX or linux_cleanup_lane(state))
            and state.status in {'failed', 'cancelled'} and 1 <= terminal_cleanup_attempt(state) <= 5):
        adapter = 'claude' if state.packet.get('target_agent') == 'claude' else 'heavy-codex'
        return {'session_id': state.task_id, 'workdir': state.repo, 'adapter': adapter}
    return None


PRO_PROVIDER_QUEUE_DETAIL = "Pro provider capacity or memory pressure: waiting before execution"


def _capacity_wait(payload: dict[str, Any]) -> bool:
    if "capacity_wait" in payload:
        return payload["capacity_wait"] is True
    # The first CPU gate wrote these exact diagnostics before the explicit
    # flag existed. Do not classify arbitrary exit 75 (locks/drift) as capacity.
    detail = payload.get("detail", "")
    return bool(
        re.fullmatch(r"Pro CPU busy: load1=[0-9]+\.[0-9]{2}, threshold=16; waiting", detail)
    )


# Exact immutable records written by schedulers that predate immediate lease
# release on `question_raised`.  Compatibility is record-bound rather than
# clock-bound: no new record can enter either legacy transition, even under a
# backwards wall clock.  An installation that has such records keeps their
# allowlist in `fleet_marshal.private.journal_compat`; a fresh installation has none.
try:
    from .private.journal_compat import LEGACY_WAITING_COMPAT_RECORDS
except ModuleNotFoundError as error:
    if error.name not in {f"{__package__}.private", f"{__package__}.private.journal_compat"}:
        raise
    LEGACY_WAITING_COMPAT_RECORDS: dict[str, tuple[str, int]] = {}


def has_result(state, result_id):
    """Acceptance can name a sealed result even after its public manifest expires."""
    return result_id in state.results or result_id in getattr(state, "compacted_gc", {})


@dataclass
class Question:
    question_id: str
    text: str
    asked_by: str
    kind: str
    asked_at: str
    answer: str | None = None
    answered_at: str | None = None
    answered_seq: int = 0
    delivered_seq: int = 0


@dataclass
class TaskState:
    task_id: str
    status: str
    packet: dict[str, Any]
    packet_sha256: str
    created_at: str
    updated_at: str
    last_progress_at: str | None = None
    last_seq: int = 0
    event_count: int = 0
    attempt: int = 0
    # Owner retries advance even when preflight fails before a claim.
    retry_count: int = 0
    enqueued_at: str | None = None
    priority: int = 5
    #: The lane work actually runs in. Equal to the packet lane unless the owner
    #: pre-approved a fallback and the task was reassigned to one.
    active_lane: str | None = None
    deferrals: list[dict[str, Any]] = field(default_factory=list)
    #: Total claims ever made on this task. `attempt` can be refunded when a
    #: provider was unavailable, so it is not a unique round number; this is.
    claims: int = 0
    approval: dict[str, Any] | None = None
    run_authorization: dict[str, Any] | None = None
    lease: dict[str, Any] | None = None
    #: Set only by ``lease_expired``.  A replacement scheduler adopts this
    #: exact provider attempt instead of spending a new attempt or launching a
    #: duplicate detached job.
    lease_recovery: dict[str, Any] | None = None
    #: The immutable (generation, node, incarnation, route) tuple this task was
    #: admitted against.  ``None`` for every task claimed under the legacy
    #: generation, which is what makes the migration additive.
    route_binding: dict[str, Any] | None = None
    #: Earlier bindings of the same node, kept so a relocation is visible in
    #: `status` rather than only in the raw ledger.
    route_history: list[dict[str, Any]] = field(default_factory=list)
    preflight: dict[str, Any] | None = None
    target_preflight: dict[str, Any] | None = None
    target_preflight_failures: int = 0
    target_preflight_retry_at: str | None = None
    target_preflight_defer_detail: str | None = None
    #: True only between a durable prepare/retry intent and its separate
    #: packet-bound authorization append.
    delegated_authorization_pending: bool = False
    memory: dict[str, Any] | None = None
    handoff: dict[str, Any] | None = None
    handoff_restores: dict[int, dict[str, Any]] = field(default_factory=dict)
    session: dict[str, Any] | None = None
    # Verified claim/reclaim fences for the current attempt only; rebuilt from
    # existing events, never supplied by an endpoint or exposed as authority.
    attempt_lease_fences: set[tuple[str, str]] = field(default_factory=set)
    prompt_delivered: bool = False
    prompt_accepted: bool = False
    prompt_acceptance: dict[str, Any] | None = None
    prompt_delivery_failures: int = 0
    #: Consecutive execution ticks that crossed to a remote provider and
    #: came back without a durable acceptance receipt. A start that stays
    #: ambiguous is bounded by this, not retried forever.
    provider_start_failures: int = 0
    provider_start_detail: str | None = None
    provider_start_errors: int = 0
    #: Ledger times of the first and latest counted start error; they bound the
    #: start budget when the endpoint has published no deadline.
    provider_start_first_error_at: str | None = None
    provider_start_last_error_at: str | None = None
    target_preflight_errors: int = 0
    #: First endpoint-published Unix deadline for the active provider attempt.
    #: Exact retries may report it again but may never move it.
    provider_start_deadline_at: int | None = None
    #: Durable evidence that a useful Codex worktree needs a bounded second
    #: process to turn it into the exact commit contract.  This is deliberately
    #: separate from ``failure``: normal retry/cleanup must not discard it.
    finalization: dict[str, Any] | None = None
    questions: dict[str, Question] = field(default_factory=dict)
    inputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    input_cutoffs: dict[int, int] = field(default_factory=dict)
    live: dict[str, Any] | None = None
    worker_requests: dict[str, dict[str, Any]] = field(default_factory=dict)
    evidence_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    result_seq: dict[str, int] = field(default_factory=dict)
    accepted_results: dict[str, dict[str, Any]] = field(default_factory=dict)
    result: dict[str, Any] | None = None
    failure: dict[str, Any] | None = None
    cancellation: dict[str, Any] | None = None
    #: Durable lifecycle of the exact coordinator Claude session after the task became
    #: terminal. The task result/status is never rolled back while this retries.
    terminal_cleanup: dict[str, Any] | None = None
    #: Terminal endpoint bytes exist but the control-side transfer was
    #: interrupted.  This is a parked recovery state, never a relaunch cue.
    transfer_parked_seq: int = 0
    unfinished_transfers: set[int] = field(default_factory=set)
    terminal_transfer: dict[str, Any] | None = None
    #: Durable reverse lineage.  Child packets remain the primary immutable
    #: parent proof; these entries make completion discoverable without a
    #: global ledger scan or a lossy provider reply.
    children: dict[str, dict[str, Any]] = field(default_factory=dict)
    scope_blocks: list[dict[str, Any]] = field(default_factory=list)
    idempotency_keys: set[str] = field(default_factory=set)
    compacted: bool = False
    compacted_model: str | None = None
    compacted_result_link: str | None = None
    cleanup_launch_sha256: str | None = None
    cleanup_generations: dict = field(default_factory=dict)
    cleanup_blobs: dict | None = None
    cleanup_artifacts_sha256: str | None = None
    cleanup_has_changes: bool = False
    compacted_gc: dict[str, str] = field(default_factory=dict)

    def completion_link_sha256(self):
        return self.compacted_result_link or result_link_sha256(self.result)

    dot_started_at: str | None = None
    dot_sent_at: str | None = None
    dot_wait_notice: str | None = None
    dot_lookup_seq: int = 0
    dot_lookup_finished_at: str | None = None

    @property
    def mode(self) -> str:
        return self.packet["mode"]

    @property
    def repo(self) -> str:
        return self.packet["repo"]

    @property
    def lane(self) -> str:
        return self.active_lane or self.packet["lane"]

    @property
    def requested_lane(self) -> str:
        """The lane the owner approved, whatever the task is running in now."""
        return self.packet["lane"]

    @property
    def cooldown_until(self) -> str | None:
        return self.deferrals[-1]["cooldown_until"] if self.deferrals else None

    @property
    def target_host(self) -> str:
        return self.packet["target_host"]

    @property
    def max_attempts(self) -> int:
        return self.packet["max_attempts"]

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATES

    @property
    def authority_root_task_id(self) -> str | None:
        return delegation_root_id(self)

    def open_questions(self) -> list[Question]:
        if self.status in {"cancelling", "cancelled"}:
            return []
        return [question for question in self.questions.values() if question.answer is None]

    def waiting_expiry_due(self, now: dt.datetime) -> bool:
        return (
            self.status == "waiting" and bool(self.open_questions())
            and (self.lease is None or lease_expired(self.lease, now))
            and parse_iso(self.updated_at) + WAITING_INACTIVITY_LIMIT < now
        )

    def question_expiry_request(self, now: dt.datetime, ttl: int) -> dict[str, Any] | None:
        if self.status != "waiting":
            return None
        questions = self.open_questions()
        # A cancellation stops the entire task. Preserve owner decisions even
        # when a clarification is also open for the same task.
        if not questions or any(q.kind != "clarification" for q in questions):
            return None
        if not any((now - parse_iso(q.asked_at)).total_seconds() >= ttl for q in questions):
            return None
        # Use the existing cancel/reconcile records so older readers can replay
        # the ledger. The scheduler acts under the center owner's expiry policy.
        return {
            "reason": QUESTION_UNANSWERED,
            "cancelled_by": "owner",
            "attempt": self.attempt,
            "lane": self.lane,
        }

    def latest_result(self) -> dict[str, Any] | None:
        if not self.results:
            return None
        return max(self.results.values(), key=lambda entry: self.result_seq[entry["result_id"]])

    def latest_result_seq(self) -> int:
        return max(self.result_seq.values(), default=0)

    def active_lane_results(self) -> list[dict[str, Any]]:
        """Results produced by the provider selected in durable lane state."""
        return [
            result for result in self.results.values()
            if result.get("lane") == self.lane
        ]

    def active_lane_result_generation(self) -> int:
        """Next provider result generation within the active execution lane."""
        return len(self.active_lane_results()) + 1

    def latest_active_lane_result(self) -> dict[str, Any] | None:
        results = self.active_lane_results()
        if not results:
            return None
        return max(
            results,
            key=lambda result: self.result_seq[result["result_id"]],
        )

    def latest_active_lane_result_seq(self) -> int:
        latest = self.latest_active_lane_result()
        return self.result_seq[latest["result_id"]] if latest is not None else 0

    def active_provider_identity(self) -> tuple[str, str]:
        """Provider/host selected by durable lane state, not packet history."""
        selected = lane_target(self.lane)
        if selected is not None:
            return selected
        return str(self.packet["target_agent"]), str(self.packet["target_host"])

    def cancellation_notice(self) -> str | None:
        cancellation = self.cancellation or {}
        reason = cancellation.get("reason", "")
        if self.status != "cancelled":
            return None
        if self.mode == "dot":
            from .dot import DOT_APPROVAL_EXPIRED

            return DOT_APPROVAL_EXPIRED if reason == DOT_APPROVAL_EXPIRED else None
        if reason.split(";", 1)[0] != QUESTION_UNANSWERED:
            return None
        question = min((item for item in self.questions.values() if item.answer is None),
                       key=lambda item: parse_iso(item.asked_at), default=None)
        if question is None:
            return None
        notice = QUESTION_CANCEL_NOTICE + question.text
        if cancellation.get("remote_state") == "unconfirmed":
            notice += "\nОстановка исполнителя не подтверждена."
        return notice

    def summary(self) -> dict[str, Any]:
        """The stable machine-readable view used by `status --json`."""
        if self.compacted:
            from .compact_task import public
            return {**public(self), "prompt_available": False, "result_available": False}
        receipt = (self.target_preflight or {}).get("receipt") or {}
        profile = self.packet if "node_execution_profile" in self.packet else receipt
        return {
            "task_id": self.task_id,
            "display_title": display_title_from_prompt(
                str(self.packet.get("prompt") or ""), self.repo
            ),
            "session_display_name": session_display_name(
                str(self.packet.get("prompt") or ""),
                self.repo,
                str(self.packet.get("target_agent") or "agent"),
                self.task_id,
            ),
            "status": self.status,
            "lane": self.lane,
            "requested_lane": self.requested_lane,
            "requested_provider": self.packet["target_agent"],
            "actual_provider": self.active_provider_identity()[0],
            "provider_policy": self.packet["provider_policy"],
            "fallback_lanes": list(self.packet["fallback_lanes"]),
            "fallback_reason": self.deferrals[-1]["detail"] if self.deferrals else None,
            "cooldown_until": self.cooldown_until,
            "deferrals": list(self.deferrals),
            "mode": self.mode,
            **{key: profile[key] for key in ("node_execution_profile", "node_execution_profile_sha256")
               if key in profile},
            **{key: receipt[key] for key in ("login_profile", "login_user", "login_uid")
               if key in receipt},
            "execution_profile": self.packet.get("execution_profile", "packet-review"),
            **({"model": self.packet["model"]} if "model" in self.packet else {}),
            "repo": self.repo,
            "repo_identity": self.packet["repo_identity"],
            "base_sha": self.packet["base_sha"],
            "source": f"{self.packet['source_agent']}@{self.packet['source_host']}",
            "target": f"{self.packet['target_agent']}@{self.packet['target_host']}",
            "scope": list(self.packet["scope"]),
            "branch": self.packet["branch"],
            "worktree": self.packet["worktree"],
            "memory_policy": self.packet["memory_policy"],
            "parent_task_id": self.packet["parent_task_id"],
            "delegation_depth": self.packet["delegation_depth"],
            "delegation_authority": self.packet.get("delegation_authority"),
            "authority_root_task_id": self.authority_root_task_id,
            "children": [self.children[key] for key in sorted(self.children)],
            "evidence_receipts": [
                self.evidence_receipts[key] for key in sorted(self.evidence_receipts)
            ],
            "scope_blocks": list(self.scope_blocks),
            "packet_sha256": self.packet_sha256,
            "prompt_sha256": self.packet["prompt_sha256"],
            "dedupe_key": self.packet["dedupe_key"],
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_progress_at": self.last_progress_at,
            "enqueued_at": self.enqueued_at,
            "priority": self.priority,
            "attempt": self.attempt,
            "claims": self.claims,
            "max_attempts": self.max_attempts,
            "event_count": self.event_count,
            "last_seq": self.last_seq,
            "approval": self.approval,
            "run_authorization": self.run_authorization,
            "lease": self.lease,
            "lease_recovery": self.lease_recovery,
            "route_binding": self.route_binding,
            "route_history": list(self.route_history),
            "source_preflight": self.preflight,
            "target_preflight": self.target_preflight,
            "target_preflight_sha256": (
                self.target_preflight["receipt_sha256"] if self.target_preflight else None
            ),
            "target_preflight_failures": self.target_preflight_failures,
            "target_preflight_retry_at": self.target_preflight_retry_at,
            "target_preflight_defer_detail": self.target_preflight_defer_detail,
            "delegated_authorization_pending": self.delegated_authorization_pending,
            "memory": self.memory,
            "handoff": self.handoff,
            "handoff_restores": [
                self.handoff_restores[attempt]
                for attempt in sorted(self.handoff_restores)
            ],
            "session": self.session,
            "live": self.live if self.live and self.live.get("attempt") == self.attempt else None,
            "input_counts": {
                delivery: sum(item.get("delivery", "saved") == delivery for item in self.inputs.values())
                for delivery in ("saved", "accepted", "rejected", "unknown")
            },
            # A session record is a binding, not a provider that took the work.
            # `working` needs the durable acceptance receipt; until then the
            # honest answer is that this task is still being started, and
            # `delivering` is reserved for a delivery actually in flight.
            "execution_phase": (
                "waiting_capacity"
                if (self.status == "running" and not self.prompt_accepted
                    and (self.provider_start_detail or "").startswith(
                        ("Pro CPU busy:", PRO_PROVIDER_QUEUE_DETAIL)))
                else
                "finalizing"
                if (self.status == "needs_finalize" or (
                    self.status == "running" and self.prompt_accepted
                    and self.live and self.live.get("attempt") == self.attempt
                    and self.live.get("phase") in {"completed", "failed", "interrupted"}
                ))
                else (
                    "working" if self.prompt_accepted else
                    "delivering"
                    if (self.prompt_delivered or self.prompt_delivery_failures)
                    else "starting"
                )
                if self.status in {"claimed", "running", "waiting", "needs_finalize"}
                else None
            ),
            "prompt_accepted": self.prompt_accepted,
            "prompt_acceptance": self.prompt_acceptance,
            "prompt_delivery_failures": self.prompt_delivery_failures,
            "provider_start_failures": self.provider_start_failures,
            "provider_start_detail": self.provider_start_detail,
            "provider_start_deadline_at": self.provider_start_deadline_at,
            "finalization": self.finalization,
            "questions": [
                {
                    "question_id": question.question_id,
                    "text": question.text,
                    "asked_by": question.asked_by,
                    "kind": question.kind,
                    "asked_at": question.asked_at,
                    "answer": question.answer,
                    "answered_at": question.answered_at,
                }
                for question in self.questions.values()
            ],
            "worker_receipts": [
                {
                    "challenge_id": challenge,
                    "worker": receipt["worker"],
                    "exit_code": receipt["exit_code"],
                    "argv": receipt["argv"],
                    "input_sha256": receipt["input_sha256"],
                    "output_sha256": receipt["output_sha256"],
                    "started_at": receipt["started_at"],
                    "finished_at": receipt["finished_at"],
                }
                for challenge, receipt in self.receipts.items()
            ],
            "results": sorted(self.results.values(), key=lambda entry: entry["attempt"]),
            "result": self.result,
            "failure": self.failure,
            "cancellation": self.cancellation,
            "cancellation_notice": self.cancellation_notice(),
            "terminal_cleanup": self.terminal_cleanup,
            "terminal_transfer": self.terminal_transfer,
        }


def _bind_route(state: "TaskState", payload: dict[str, Any]) -> None:
    """Pin the task to one executor identity, once and for all.

    A claim under a topology generation records which node, which incarnation of
    that node and which pinned transport record it was admitted against.  Later
    claims of the same task may see a different *route* — that is what
    `node relocate` is for, and a task that survived a relocation should — but
    they may never see a different node or a different incarnation.  Moving a
    task to another machine is a decision the owner makes through an approved
    fallback, never a side effect of a scheduler restart.

    Absent on both sides is the legacy generation and is left alone: a ledger
    written before Mobility v2 has no binding, and adding one retroactively
    would claim knowledge the record does not contain.
    """
    binding = payload.get("route")
    if binding is None:
        return
    previous = state.route_binding
    if previous is not None:
        if (previous["node_id"], previous["instance_id"]) != (
            binding["node_id"],
            binding["instance_id"],
        ):
            raise AiLinkError(
                f"task {state.task_id} is bound to node {previous['node_id']} "
                f"instance {previous['instance_id']}; a claim may not move it to "
                f"{binding['node_id']}/{binding['instance_id']} without an owner-approved "
                "fallback"
            )
        was = tuple(previous.get(key) for key in ("lane", "profile", "target_agent"))
        now = tuple(binding.get(key) for key in ("lane", "profile", "target_agent"))
        if was != now:
            raise AiLinkError(
                f"task {state.task_id} is bound to a {'/'.join(str(part) for part in was)} "
                f"machine and this claim presents {'/'.join(str(part) for part in now)}; "
                "one node id names one compatibility class for its whole life"
            )
        if int(binding.get("route_generation", 1)) < int(
            previous.get("route_generation", 1)
        ):
            raise AiLinkError(
                f"task {state.task_id} would be re-bound to route generation "
                f"{binding.get('route_generation')} below its current "
                f"{previous.get('route_generation')}; a transport fence does not "
                "move backwards"
            )
        state.route_history.append(dict(previous))
    state.route_binding = dict(binding)


def _require_active_lease(state: TaskState, lease_id: str, what: str) -> dict[str, Any]:
    if not state.lease or state.lease["lease_id"] != lease_id:
        raise AiLinkError(f"{what} does not match the active lease of {state.task_id}")
    return state.lease


def _legacy_waiting_compatibility(state: TaskState, record: dict[str, Any]) -> bool:
    """Admit only exact, pinned records written by the old state machine."""
    signature = record.get("record_sha256")
    if not isinstance(signature, str):
        return False
    expected_identity = LEGACY_WAITING_COMPAT_RECORDS.get(signature)
    if expected_identity != (record.get("task_id"), record.get("seq")):
        return False
    unsigned = {
        key: value
        for key, value in record.items()
        if key not in {"peer_uid", "peer_role", "record_sha256"}
    }
    if hash_object(unsigned) != signature:
        return False
    event = record["event"]
    payload = record["payload"]
    recovery = state.lease_recovery
    if recovery is None or recovery["attempt"] != state.attempt:
        return False
    if event == "lease_expired":
        return (
            state.status == "waiting"
            and state.lease is None
            and recovery["lease_id"] == payload["lease_id"]
            and recovery["attempt"] == payload["attempt"]
        )
    if event == "question_raised":
        return (
            state.status == "queued"
            and state.lease is None
            and not state.open_questions()
        )
    return False


def _reopen_parent(states: dict[str, TaskState], child: TaskState, status: str, attempt: int) -> None:
    parent = states.get(child.packet.get("parent_task_id"))
    if parent is not None and child.task_id in parent.children:
        parent.children[child.task_id].update(
            status=status, result_id=None, result_sha256=None, completed_at=None, attempt=attempt
        )


def _rescue_transition(child: TaskState, event: str) -> bool:
    if event == "remote_terminal_transfer_pending":
        return child.status == "failed"
    return (event in {"task_completed", "task_failed"}
            and child.status == "REMOTE_TERMINAL_TRANSFER_PENDING"
            and f"transfer-rescue:{child.attempt}" in child.idempotency_keys)


def _project_rescued_child(states: dict[str, TaskState], child: TaskState, recorded_at: str) -> None:
    """Refresh a closed link from the child's own records, without a second suffix.

    Older centers keep the first completion throughout transfer rescue. If it
    was missing after a crash, leave the first suffix to the normal writer.
    """
    parent = states.get(child.packet.get("parent_task_id"))
    link = parent.children.get(child.task_id) if parent else None
    if link is None:
        return
    if not child.is_terminal:
        if link["completed_at"] is not None:
            _reopen_parent(states, child, child.status, child.attempt)
    elif link["status"] == "REMOTE_TERMINAL_TRANSFER_PENDING":
        link.update(
            status=child.status, completed_at=recorded_at, attempt=child.attempt,
            result_id=child.result["result_id"] if child.result else None,
            result_sha256=child.completion_link_sha256(),
        )


def apply_event(states: dict[str, TaskState], record: dict[str, Any]) -> TaskState:
    """Apply one verified record, enforcing the legal transition table."""
    event = record["event"]
    if event in SEGMENT_EVENTS:
        return apply_segment_event(states, record)
    task_id = record["task_id"]
    spec = EVENT_SPECS[event]
    payload = record["payload"]
    state = states.get(task_id)
    legacy_waiting_compatibility = False

    if event == "task_prepared":
        if state is not None:
            raise AiLinkError(f"task {task_id} is prepared twice")
        packet = payload["packet"]
        if packet["task_id"] != task_id:
            raise AiLinkError(f"packet task id does not match record task id: {task_id}")
        parent = packet["parent_task_id"]
        if parent is not None:
            ancestor = states.get(parent)
            if ancestor is None:
                raise AiLinkError(f"delegated task references unknown parent {parent}")
            if packet["delegation_depth"] != ancestor.packet["delegation_depth"] + 1:
                raise AiLinkError("delegation_depth must be exactly one deeper than the parent")
            if packet.get("delegation_authority") is not None:
                validate_delegated_child(
                    parent=ancestor,
                    child_packet=packet,
                    states=states,
                )
        elif packet.get("delegation_authority") is not None:
            authority = validate_delegation_grant(packet["delegation_authority"])
            if authority["root_task_id"] != task_id:
                raise AiLinkError("root delegation authority names another task")
        state = TaskState(
            task_id=task_id,
            status="prepared",
            packet=packet,
            packet_sha256=payload["packet_sha256"],
            created_at=record["recorded_at"],
            updated_at=record["recorded_at"],
            preflight=payload["preflight"],
            delegated_authorization_pending=(
                packet.get("delegated_implement_intent") is True
            ),
        )
        states[task_id] = state
    else:
        if state is None:
            raise AiLinkError(f"event {event} references unknown task {task_id}")
        if getattr(state, "compacted", False) and spec.target and spec.target not in TERMINAL_STATES:
            raise AiLinkError("This task was compacted after seven days. Submit a new task.")
        legacy_waiting_compatibility = _legacy_waiting_compatibility(state, record)
        if (
            (
                (spec.sources is not None and state.status not in spec.sources)
                # Modern waiting expiry must release an actual lease. Only
                # the verified legacy records may expire an already lost one.
                or (event == "lease_expired" and state.status == "waiting" and state.lease is None)
            )
            and not legacy_waiting_compatibility
        ):
            raise AiLinkError(
                f"illegal transition: {event} is not allowed from {state.status} (task {task_id})"
            )

    key = record["idempotency_key"]
    if key in state.idempotency_keys:
        raise AiLinkError(f"duplicate idempotency key in ledger: {key} (task {task_id})")
    state.idempotency_keys.add(key)

    if event == "target_preflight_recorded":
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("target preflight is not bound to this task packet")
        if payload["target_host"] != state.active_provider_identity()[1]:
            raise AiLinkError("target preflight was performed on a different host")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("target preflight does not name the next attempt")
        if state.target_preflight is not None and state.target_preflight["attempt"] == payload["attempt"]:
            raise AiLinkError("target preflight was already recorded for this task phase")
        if payload["ok"]:
            profile_error = profile_receipt_error(state.packet, payload["receipt"])
            if profile_error:
                raise AiLinkError(profile_error)
        state.target_preflight = dict(payload)
        state.target_preflight_failures = 0
        state.target_preflight_errors = 0
        state.target_preflight_retry_at = None
        state.target_preflight_defer_detail = None

    elif event == "target_preflight_deferred":
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("target preflight deferral changed the task packet")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("target preflight deferral names a different attempt")
        if payload["failure_count"] != state.target_preflight_failures + 1:
            raise AiLinkError("target preflight failure count is not consecutive")
        if state.target_preflight is not None and state.target_preflight.get("attempt") == payload["attempt"]:
            raise AiLinkError("target preflight deferral cannot supersede a receipt")
        state.target_preflight_failures = payload["failure_count"]
        state.target_preflight_errors += not _capacity_wait(payload)
        state.target_preflight_retry_at = payload["retry_at"]
        state.target_preflight_defer_detail = payload["detail"]

    elif event == "target_preflight_recovery_requested":
        current = state.target_preflight
        if current is None or current.get("ok") is not False:
            raise AiLinkError("target preflight recovery requires one failed receipt")
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("target preflight recovery changed the task packet")
        if payload["attempt"] != state.attempt + 1 or current.get("attempt") != payload["attempt"]:
            raise AiLinkError("target preflight recovery names a different attempt")
        if current.get("receipt_sha256") != payload["receipt_sha256"]:
            raise AiLinkError("target preflight recovery names a different receipt")
        if state.run_authorization is None:
            raise AiLinkError("target preflight recovery has no run authorization")
        if state.failure is not None or state.attempt != 0:
            raise AiLinkError("target preflight recovery is not a preclaim legacy gap")
        if f"target-preflight-fail:{payload['attempt']}" not in state.idempotency_keys:
            raise AiLinkError("target preflight recovery has no legacy failure collision")
        if current.get("detail") != (
            "target_endpoint: the exact-base source export semantically "
            "refused the signed transfer"
        ):
            raise AiLinkError("target preflight recovery has a different failure")
        if state.lease is not None or state.lease_recovery is not None or state.session is not None:
            raise AiLinkError("target preflight recovery cannot replace provider state")
        state.target_preflight = None
        state.target_preflight_failures = 0
        state.target_preflight_errors = 0
        state.target_preflight_retry_at = None
        state.target_preflight_defer_detail = None

    elif event == "approval_requested":
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("approval request is not bound to this task packet")
        if state.mode == "dot" and state.packet.get("dot_approval_mode", "owner") != "owner":
            raise AiLinkError("automatic Dot packet cannot enter owner approval")

    elif event == "dot_policy_queued":
        if state.mode != "dot" or not state.packet["dot_category"] or payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("Dot policy authorization differs from the task")
        if "dot_approval_mode" in state.packet and (
            state.packet["dot_approval_mode"] != "reference" or state.packet["dot_category"] != "reference"
        ):
            raise AiLinkError("automatic Dot packet must be a reference")
        state.approval = {
            "approval_id": state.packet_sha256,
            "packet_sha256": state.packet_sha256,
            "channel": "dot-policy",
            "approved_at": record["recorded_at"],
        }
        state.enqueued_at = record["recorded_at"]

    elif event == "dot_sent":
        if state.mode != "dot" or state.dot_sent_at is not None:
            raise AiLinkError("Dot send receipt differs from the task")
        state.dot_sent_at = record["recorded_at"]

    elif event == "dot_wait_observed":
        if state.mode != "dot":
            raise AiLinkError("Dot wait notice requires a Dot task")
        state.dot_wait_notice = payload["notice"]

    elif event == "dot_lookup_requested":
        from .dot import lookup_due

        if not lookup_due(state) or state.dot_lookup_seq:
            raise AiLinkError("Dot task has no pending late reply to look up")
        state.dot_lookup_seq = record["seq"]

    elif event == "dot_lookup_finished":
        if state.mode != "dot" or not state.dot_lookup_seq:
            raise AiLinkError("Dot task has no requested lookup")
        state.dot_lookup_seq = 0
        state.dot_lookup_finished_at = record["recorded_at"]

    elif event in {
        "task_run_authorized",
        "task_delegated_authorized",
        "task_inherited_authorized",
    }:
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("run authorization is not bound to this task packet")
        if state.run_authorization is not None:
            raise AiLinkError("a task may carry only one run authorization")
        if event == "task_inherited_authorized":
            authority = state.packet.get("delegation_authority")
            if authority is None:
                raise AiLinkError("inherited authorization has no immutable task authority")
            if payload["policy"] != DELEGATION_POLICY_ID or payload["policy"] != authority["policy"]:
                raise AiLinkError("inherited authorization policy differs from the task authority")
            if payload["origin"] != authority["origin"]:
                raise AiLinkError("inherited authorization origin differs from the task authority")
            if payload["authority_root_task_id"] != authority["root_task_id"]:
                raise AiLinkError("inherited authorization names another authority root")
            if payload["parent_task_id"] != state.packet["parent_task_id"]:
                raise AiLinkError("inherited authorization names another parent")
            if payload["authorized_by"] != state.packet["source_agent"]:
                raise AiLinkError("inherited authorization names another submitting agent")
            if payload["priority"] > int(delegation_grant_value(authority, "max_priority")):
                raise AiLinkError("inherited authorization exceeds its immutable priority bound")
            packet_role = state.packet.get("delegation_submitter_role")
            if packet_role in {
                "standing-root", "standing-coordinator", "managed-provider",
                "ancestor-coordinator",
            }:
                if payload.get("submission_role") != packet_role:
                    raise AiLinkError("inherited authorization changed the submitter role")
                expected_principal = (
                    f"{state.packet['source_agent']}@{state.packet['source_host']}"
                )
                if payload.get("submitted_by_principal") != expected_principal:
                    raise AiLinkError("inherited authorization changed the submitting principal")
                if payload.get("submitted_by_task_id") != state.packet.get(
                    "delegation_submitter_task_id"
                ):
                    raise AiLinkError("inherited authorization changed the submitting task")
        state.run_authorization = dict(payload)
        state.delegated_authorization_pending = False

    elif event == "task_child_linked":
        child = states.get(payload["child_task_id"])
        if child is None or child.packet.get("parent_task_id") != state.task_id:
            raise AiLinkError("child link does not name a direct descendant")
        if child.packet_sha256 != payload["child_packet_sha256"]:
            raise AiLinkError("child link changed the descendant packet")
        authority = child.packet.get("delegation_authority") or {}
        if (
            payload["authority_root_task_id"] != authority.get("root_task_id")
            or payload["policy"] != authority.get("policy")
            or payload["mode"] != child.mode
            or payload["scope"] != child.packet["scope"]
        ):
            raise AiLinkError("child link differs from immutable descendant authority")
        if child.task_id in state.children:
            raise AiLinkError("child was linked twice")
        state.children[child.task_id] = {
            **dict(payload),
            "linked_at": record["recorded_at"],
            "status": child.status,
            "result_id": None,
            "result_sha256": None,
            "completed_at": None,
            "attempt": child.attempt,
        }

    elif event == "task_child_completed":
        child = states.get(payload["child_task_id"])
        link = state.children.get(payload["child_task_id"])
        if child is None or link is None:
            raise AiLinkError("child completion has no durable parent link")
        if not child.is_terminal or payload["terminal_status"] != child.status:
            raise AiLinkError("child completion differs from descendant terminal state")
        if payload["child_packet_sha256"] != child.packet_sha256:
            raise AiLinkError("child completion changed the descendant packet")
        completion_attempt = payload.get("attempt", child.attempt)
        if completion_attempt != child.attempt:
            raise AiLinkError("child completion belongs to another attempt")
        expected_result = child.result["result_id"] if child.result else None
        if payload["result_id"] != expected_result:
            raise AiLinkError("child completion cites another result generation")
        expected_result_sha = child.completion_link_sha256()
        legacy_result_sha = hash_object(child.result) if child.result else None
        if payload["result_sha256"] not in {expected_result_sha, legacy_result_sha}:
            raise AiLinkError("child completion changed the terminal result provenance")
        if link["completed_at"] is not None:
            raise AiLinkError("child completion was recorded twice")
        link.update(
            {
                "status": payload["terminal_status"],
                "result_id": payload["result_id"],
                "result_sha256": payload["result_sha256"],
                "completed_at": record["recorded_at"],
                "attempt": completion_attempt,
            }
        )

    elif event == "task_scope_blocked":
        from .delegation import scopes_overlap

        if state.mode != "implement" or payload["repo"] != state.repo:
            raise AiLinkError("write-scope block differs from the queued task")
        if payload["scope"] != state.packet["scope"]:
            raise AiLinkError("write-scope block changed the queued task scope")
        for conflict_id in payload["conflicting_task_ids"]:
            conflict = states.get(conflict_id)
            if (
                conflict is None
                or conflict.mode != "implement"
                or conflict.repo != state.repo
                or (
                    conflict.packet.get("delegation_authority") or {}
                ).get("root_task_id")
                != (state.packet.get("delegation_authority") or {}).get("root_task_id")
                or conflict.status not in {"claimed", "running", "waiting", "needs_finalize"}
                or not scopes_overlap(state.packet["scope"], conflict.packet["scope"])
            ):
                raise AiLinkError("write-scope block cites no active overlapping implementation")
        state.scope_blocks.append(
            {**dict(payload), "blocked_at": record["recorded_at"]}
        )

    elif event == "task_preauthorized_queued":
        authorization = state.run_authorization
        if authorization is None:
            raise AiLinkError("runner queue transition has no owner authorization")
        for field in ("packet_sha256", "request_id", "priority"):
            if payload[field] != authorization[field]:
                raise AiLinkError(f"runner queue transition changed authorization {field}")
        if payload["authorization_sha256"] != hash_object(authorization):
            raise AiLinkError("runner queue transition forged the authorization hash")
        if payload["lane"] != state.lane or payload["attempt"] != state.attempt + 1:
            raise AiLinkError("runner queue transition changed lane or attempt")
        state.approval = {
            "approval_id": payload["authorization_sha256"],
            "packet_sha256": payload["packet_sha256"],
            "channel": "preauthorized",
            "approved_at": record["recorded_at"],
        }
        if "node_execution_profile" in state.packet and not (
            state.target_preflight and state.target_preflight["ok"]
            and state.target_preflight["attempt"] == payload["attempt"]
        ):
            raise AiLinkError("node execution profile requires target preflight before queueing")
        state.enqueued_at = record["recorded_at"]
        state.priority = payload["priority"]

    elif event == "task_approved":
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("approval is not bound to this task packet")
        state.approval = {
            "approval_id": payload["approval_id"],
            "packet_sha256": payload["packet_sha256"],
            "channel": payload["channel"],
            "approved_at": record["recorded_at"],
        }

    elif event == "task_queued":
        if payload["lane"] != state.lane:
            raise AiLinkError("a task cannot be queued into a different lane than its packet")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("queued attempt number is not the next attempt")
        state.enqueued_at = record["recorded_at"]
        state.priority = payload["priority"]

    elif event == "task_live_updated":
        if payload["attempt"] != state.attempt or not state.session:
            raise AiLinkError("live update does not belong to the current session")
        if state.live and state.live["attempt"] == state.attempt:
            answered = payload.get("answer_ids", [])
            continuing = (state.live["phase"] == "waiting" and payload["phase"] in {"running", "completed", "failed", "interrupted"}
                and answered and set(answered) == {q["question_id"] for q in state.live.get("questions", [])}
                and all(identifier in state.questions and state.questions[identifier].answer is not None
                        for identifier in answered))
            if state.live["thread_id"] != payload["thread_id"] or (state.live["turn_id"] != payload["turn_id"] and not continuing):
                raise AiLinkError("live update cannot replace the active thread/turn")
            if state.live["phase"] not in {"running", "waiting"} and payload["phase"] != state.live["phase"]:
                raise AiLinkError("completed live turn cannot restart")
            if state.live["phase"] == "waiting" and payload["phase"] == "running" and not continuing:
                raise AiLinkError("live continuation requires answers to the exact questions")
        for identifier in payload.get("answer_ids", []):
            question = state.questions.get(identifier)
            if question is None or question.answer is None:
                raise AiLinkError("live acknowledgement names an unanswered question")
            if not question.delivered_seq:
                question.delivered_seq = record["seq"]
        for identifier, status in payload["deliveries"].items():
            item = state.inputs.get(identifier)
            if item is None or item["attempt"] != state.attempt:
                raise AiLinkError("live delivery names another attempt or unknown input")
            previous = item.get("delivery")
            if previous and previous != status:
                raise AiLinkError("live delivery acknowledgement cannot be rewritten")
            item["delivery"] = status
            item["thread_id"], item["turn_id"] = payload["thread_id"], payload["turn_id"]
        state.live = {**payload, "updated_at": record["recorded_at"]}

    elif event == "task_input_recorded":
        from .task_inputs import input_attempt
        if payload["attempt"] != input_attempt(state):
            raise AiLinkError("clarification belongs to a different attempt")
        if payload["request_id"] in state.inputs:
            raise AiLinkError("clarification request already recorded")
        state.inputs[payload["request_id"]] = {
            **payload, "seq": record["seq"], "recorded_at": record["recorded_at"],
        }

    elif event == "task_claimed":
        if payload["lane"] != state.lane:
            raise AiLinkError("claim lane does not match the task packet")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("claimed attempt number is not the next attempt")
        if payload["attempt"] > state.max_attempts:
            raise AiLinkError("claim exceeds the approved attempt budget")
        if state.approval is None:
            raise AiLinkError("a task without a recorded owner approval cannot be claimed")
        state.attempt = payload["attempt"]
        state.input_cutoffs[state.attempt] = record["seq"]
        state.claims += 1
        state.lease = {
            "lease_id": payload["lease_id"],
            "lease_owner": payload["lease_owner"],
            "expires_at": payload["expires_at"],
            "attempt": payload["attempt"],
            "acquired_at": record["recorded_at"],
            # Kept so `status` can answer "why was this allowed to start?"
            # without re-reading the raw ledger.
            "gate": payload["gate"],
        }
        _bind_route(state, payload)
        state.lease_recovery = None
        state.attempt_lease_fences = {(payload["lease_id"], payload["lease_owner"])}
        # A lease belongs to a scheduler incarnation; the detached provider
        # session belongs to the task.  Reclaiming an expired lease must adopt
        # that exact session instead of forgetting it and launching a duplicate.
        # An explicit owner retry clears the session in `task_requeued` below.

    elif event == "task_reclaimed":
        recovery = state.lease_recovery
        if recovery is None:
            raise AiLinkError("a task without an expired lease cannot be reclaimed")
        if payload["previous_lease_id"] != recovery["lease_id"]:
            raise AiLinkError("reclaim does not name the expired lease")
        if payload["attempt"] != state.attempt or payload["lane"] != state.lane:
            raise AiLinkError("reclaim must preserve the provider attempt and lane")
        if state.approval is None:
            raise AiLinkError("a task without owner approval cannot be reclaimed")
        state.claims += 1
        state.lease = {
            "lease_id": payload["lease_id"],
            "lease_owner": payload["lease_owner"],
            "expires_at": payload["expires_at"],
            "attempt": payload["attempt"],
            "acquired_at": record["recorded_at"],
            "gate": payload["gate"],
        }
        _bind_route(state, payload)
        state.lease_recovery = None
        state.attempt_lease_fences.add((payload["lease_id"], payload["lease_owner"]))

    elif event == "execution_started":
        if state.mode == "dot" and state.dot_started_at is None:
            state.dot_started_at = record["recorded_at"]
        _require_active_lease(state, payload["lease_id"], "execution")
        if payload["attempt"] != state.attempt:
            raise AiLinkError("execution attempt does not match the claimed attempt")
        state.lease["executor"] = payload["executor"]
        state.lease["plan_sha256"] = payload["plan_sha256"]

    elif event == "lease_renewed":
        lease = _require_active_lease(state, payload["lease_id"], "lease renewal")
        lease["expires_at"] = payload["expires_at"]

    elif event == "lease_expired":
        if state.lease is not None:
            _require_active_lease(state, payload["lease_id"], "lease expiry")
        elif not legacy_waiting_compatibility:
            raise AiLinkError(
                f"lease expiry does not match the active lease of {state.task_id}"
            )
        if payload["attempt"] != state.attempt:
            raise AiLinkError("lease expiry attempt does not match the claimed attempt")
        state.lease = None
        state.enqueued_at = record["recorded_at"]
        state.lease_recovery = {
            "lease_id": payload["lease_id"],
            "attempt": payload["attempt"],
            "expired_at": record["recorded_at"],
        }

    elif event == "memory_snapshot_recorded":
        if payload["policy"] != state.packet["memory_policy"]:
            raise AiLinkError("memory snapshot policy differs from the approved packet")
        receipt = payload["receipt"] or {}
        state.memory = {
            "policy": payload["policy"],
            "status": payload["status"],
            "provider": payload["provider"],
            "snapshot_sha256": payload["snapshot_sha256"],
            "reason": payload["reason"],
            "selection": receipt.get("selection"),
            "index_sha256": receipt.get("index_sha256"),
            "file_count": receipt.get("file_count", 0),
            "total_bytes": receipt.get("total_bytes", 0),
            "binding": receipt.get("binding"),
        }

    elif event == "handoff_uploaded":
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("handoff upload is not bound to this task packet")
        if payload["base_sha"] != state.packet["base_sha"]:
            raise AiLinkError("handoff base differs from the approved task base")
        if payload["repository"] != state.packet["repo"]:
            raise AiLinkError("handoff repository differs from the task repository")
        if state.handoff is not None:
            raise AiLinkError("a task may carry only one immutable handoff")
        state.handoff = dict(payload)

    elif event == "handoff_restored":
        if state.handoff is None:
            raise AiLinkError("a handoff restore has no recorded handoff upload")
        if payload["attempt"] != state.attempt:
            raise AiLinkError("handoff restore attempt differs from the claimed attempt")
        if payload["packet_sha256"] != state.packet_sha256:
            raise AiLinkError("handoff restore is not bound to this task packet")
        for field in ("blob_sha256", "bundle_sha256"):
            if payload[field] != state.handoff[field]:
                raise AiLinkError(f"handoff restore {field} differs from the uploaded handoff")
        if state.attempt in state.handoff_restores:
            raise AiLinkError("handoff restore was recorded twice for one attempt")
        state.handoff_restores[state.attempt] = dict(payload)

    elif event == "session_started":
        if (
            state.handoff is not None
            and payload["adapter"] == "heavy-codex"
            and state.attempt not in state.handoff_restores
        ):
            raise AiLinkError("a Codex handoff session cannot start before exact restore")
        state.session = {
            "adapter": payload["adapter"],
            "session_id": payload["session_id"],
            "workdir": payload["workdir"],
            "plan_sha256": payload["plan_sha256"],
            "executor": payload["executor"],
            "started_at": record["recorded_at"],
        }
        if "result_generation" in payload:
            state.session["result_generation"] = payload["result_generation"]
        for field in (
            "acceptance_plan_sha256",
            "acceptance_lease_id",
            "acceptance_lease_owner",
        ):
            if field in payload:
                state.session[field] = payload[field]

    elif event == "prompt_delivered":
        if not state.session or state.session["session_id"] != payload["session_id"]:
            raise AiLinkError("prompt delivery does not match the active session")
        if payload["prompt_sha256"] != state.packet["prompt_sha256"]:
            raise AiLinkError("delivered prompt hash differs from the approved packet")
        state.prompt_delivered = True

    elif event == "prompt_accepted":
        if not state.prompt_delivered:
            raise AiLinkError("prompt acceptance cannot precede prompt delivery")
        if not state.session or state.session["session_id"] != payload["session_id"]:
            raise AiLinkError("prompt acceptance does not match the active session")
        if payload["prompt_sha256"] != state.packet["prompt_sha256"]:
            raise AiLinkError("accepted prompt hash differs from the approved packet")
        state.prompt_accepted = True
        state.prompt_acceptance = dict(payload)

    elif event == "prompt_delivery_deferred":
        if payload["attempt"] != state.attempt:
            raise AiLinkError("prompt delivery deferral belongs to another attempt")
        if payload["failure_count"] != state.prompt_delivery_failures + 1:
            raise AiLinkError("prompt delivery failure count is not consecutive")
        state.prompt_delivery_failures = payload["failure_count"]

    elif event == "provider_start_deferred":
        if payload["attempt"] != state.attempt:
            raise AiLinkError("provider start deferral belongs to another attempt")
        if payload["failure_count"] != state.provider_start_failures + 1:
            raise AiLinkError("provider start failure count is not consecutive")
        if state.prompt_accepted:
            raise AiLinkError("an accepted provider start cannot be deferred")
        deadline = payload.get("deadline_at")
        if (
            deadline is not None
            and state.provider_start_deadline_at is not None
            and deadline != state.provider_start_deadline_at
        ):
            raise AiLinkError("the endpoint moved an immutable provider start deadline")
        if deadline is not None:
            state.provider_start_deadline_at = deadline
        state.provider_start_failures = payload["failure_count"]
        if not _capacity_wait(payload):
            if not state.provider_start_errors:
                state.provider_start_first_error_at = record["recorded_at"]
            state.provider_start_last_error_at = record["recorded_at"]
            state.provider_start_errors += 1
        state.provider_start_detail = payload["detail"]

    elif event == "codex_finalization_requested":
        if payload["attempt"] != state.attempt or payload["lane"] != state.lane:
            raise AiLinkError("Codex finalization differs from the active execution")
        state.finalization = {
            **dict(payload),
            "requested_at": record["recorded_at"],
        }

    elif event == "provider_start_reconcile_requested":
        if payload["attempt"] != state.attempt or payload["lane"] != state.lane:
            raise AiLinkError("provider start reconciliation differs from the active execution")
        if state.prompt_accepted:
            raise AiLinkError("an accepted provider start cannot be reconciled as unaccepted")
        state.cancellation = {
            "kind": "provider-start-failure",
            "reason": payload["reason"],
            "requested_at": record["recorded_at"],
            "attempt": payload["attempt"],
            "lane": payload["lane"],
            "endpoint_state": payload["endpoint_state"],
            "result_id": payload["result_id"],
        }
        state.lease = None
        state.lease_recovery = None

    elif event == "provider_start_reconcile_completed":
        if not state.cancellation or state.cancellation.get("kind") != "provider-start-failure":
            raise AiLinkError("provider start reconciliation has no failure request")
        if payload["attempt"] != state.cancellation["attempt"]:
            raise AiLinkError("provider start reconciliation belongs to another attempt")
        if payload["lane"] != state.cancellation["lane"]:
            raise AiLinkError("provider start reconciliation belongs to another lane")
        if payload["result_id"] != state.cancellation["result_id"]:
            raise AiLinkError("provider start reconciliation cites a different diagnostic")
        state.cancellation.update(
            {
                "provider": payload["provider"],
                "remote_state": payload["remote_state"],
                "receipt_sha256": payload["receipt_sha256"],
                "reconciled_at": record["recorded_at"],
            }
        )
        state.failure = {
            "reason": payload["reason"],
            "stage": "provider-start",
            "exit_code": 69,
            "result_id": payload["result_id"],
            "attempt": payload["attempt"],
            "failed_at": record["recorded_at"],
        }

    elif event == "answers_delivered":
        if not state.session or state.session["session_id"] != payload["session_id"]:
            raise AiLinkError("answer delivery does not match the active session")
        if payload["result_generation"] != state.active_lane_result_generation():
            raise AiLinkError("answer delivery has the wrong result generation")
        for identifier in payload["question_ids"]:
            question = state.questions.get(identifier)
            if question is None or question.answer is None:
                raise AiLinkError("only recorded owner answers may be delivered")
            if question.delivered_seq:
                raise AiLinkError(f"answer was already delivered: {identifier}")
            question.delivered_seq = record["seq"]

    elif event == "worker_run_requested":
        challenge = payload["challenge_id"]
        if challenge in state.worker_requests:
            raise AiLinkError(f"worker challenge reused: {challenge}")
        state.worker_requests[challenge] = dict(payload)

    elif event == "worker_receipt_recorded":
        receipt = payload["receipt"]
        challenge = receipt["challenge_id"]
        request = state.worker_requests.get(challenge)
        if request is None:
            raise AiLinkError(f"worker receipt without a recorded request: {challenge}")
        if challenge in state.receipts:
            raise AiLinkError(f"worker receipt replayed: {challenge}")
        if receipt["worker"] != request["worker"]:
            raise AiLinkError("worker receipt names a different worker than requested")
        if receipt["argv"] != request["argv"]:
            raise AiLinkError("worker receipt argv differs from the requested command")
        if receipt["input_sha256"] != request["input_sha256"]:
            raise AiLinkError("worker receipt input hash differs from the request")
        state.receipts[challenge] = receipt

    elif event == "question_raised":
        if state.status == "queued" and not legacy_waiting_compatibility:
            raise AiLinkError(
                "a queued task cannot raise a question without an allowlisted "
                "legacy detached-provider record"
            )
        question_id = payload["question_id"]
        if question_id in state.questions:
            raise AiLinkError(f"duplicate question id: {question_id}")
        state.questions[question_id] = Question(
            question_id=question_id,
            text=payload["text"],
            asked_by=payload["asked_by"],
            kind=payload["kind"],
            asked_at=record["recorded_at"],
        )
        # A question is owner work, not provider occupancy. Preserve the
        # exact attempt for an answer-driven reclaim, but release capacity now.
        if state.lease is not None and not (state.live and state.live.get("phase") == "waiting"):
            state.lease_recovery = {
                "lease_id": state.lease["lease_id"],
                "attempt": state.attempt,
                "expired_at": record["recorded_at"],
            }
            state.lease = None

    elif event == "answer_provided":
        question = state.questions.get(payload["question_id"])
        if question is None:
            raise AiLinkError(f"answer to unknown question: {payload['question_id']}")
        if question.answer is not None:
            raise AiLinkError(f"question already answered: {payload['question_id']}")
        if payload["answered_by"] != "owner" and question.kind != "clarification":
            raise AiLinkError("only the owner answers permission or expansion questions")
        question.answer = payload["text"]
        question.answered_at = record["recorded_at"]
        question.answered_seq = record["seq"]
        # Work resumes only when nothing is still open.  The queued reclaim
        # adopts the preserved attempt rather than starting a second provider.
        state.status = "waiting" if state.open_questions() else (
            "running" if state.live and state.live.get("phase") == "waiting" and state.lease else "queued")
        if state.status == "queued":
            state.enqueued_at = record["recorded_at"]
        state.last_progress_at = state.updated_at = record["recorded_at"]
        state.last_seq = record["seq"]
        state.event_count += 1
        return state

    elif event == "evidence_receipt_recorded":
        receipt = payload["receipt"]
        if receipt["task_id"] != state.task_id or receipt["attempt"] != state.attempt:
            raise AiLinkError("evidence receipt differs from the active task attempt")
        if receipt["root_task_id"] != (state.authority_root_task_id or state.task_id):
            raise AiLinkError("evidence receipt differs from the task family root")
        if receipt["receipt_id"] in state.evidence_receipts:
            raise AiLinkError("evidence receipt was recorded twice")
        state.evidence_receipts[receipt["receipt_id"]] = dict(receipt)

    elif event == "run_result_recorded":
        if state.status == "completed":
            from .dot import DOT_PENDING, DOT_UNSENT, lookup_due

            allowed = {0, DOT_PENDING} if state.dot_sent_at else {0, DOT_PENDING, DOT_UNSENT}
            if not lookup_due(state) or not state.dot_lookup_seq or payload["exit_code"] not in allowed:
                raise AiLinkError("a completed task can only persist a requested late Dot lookup")
            state.result = {
                **state.result, "result_id": payload["result_id"], "exit_code": payload["exit_code"],
                "report_sha256": payload["blobs"]["final"]["sha256"],
                "provenance": payload.get("provenance"),
            }
            state.dot_lookup_seq = 0
            state.dot_lookup_finished_at = record["recorded_at"]
        if payload["attempt"] != state.attempt:
            raise AiLinkError("result attempt does not match the claimed attempt")
        if payload["lane"] != state.lane:
            raise AiLinkError("result lane does not match the task packet")
        if payload["prompt_sha256"] != state.packet["prompt_sha256"]:
            raise AiLinkError("result prompt hash differs from the approved packet")
        if payload["result_id"] in state.results:
            raise AiLinkError(f"result recorded twice: {payload['result_id']}")
        provenance = payload.get("provenance")
        if provenance is not None:
            if provenance["base_sha"] != state.packet["base_sha"]:
                raise AiLinkError("result provenance base differs from the immutable packet")
            if state.mode in {"ask", "review"} and (
                provenance["result_sha"] != state.packet["base_sha"]
                or provenance["changed_paths"]
            ):
                raise AiLinkError("read-only result provenance claims repository mutation")
            if not changed_paths_within_scope(
                state.packet["scope"], provenance["changed_paths"],
                # Keep replay compatible with historical unscoped packets.
                allow_unscoped=True,
            ):
                raise AiLinkError("result provenance contains a changed path outside task scope")
            if provenance["artifacts"] != payload["artifacts"]:
                raise AiLinkError("result provenance artifact manifest differs from persistence")
        state.results[payload["result_id"]] = dict(payload)
        state.result_seq[payload["result_id"]] = record["seq"]

    elif event == "result_accepted":
        result_id = payload["result_id"]
        if not has_result(state, result_id) or result_id in state.accepted_results:
            raise AiLinkError("acceptance requires one unaccepted persisted result on this task")
        actor = payload["accepted_by"]
        if actor != "owner":
            own_standing_root = (
                actor == state.task_id
                and state.packet.get("parent_task_id") is None
                and (state.packet.get("delegation_authority") or {}).get("origin") == "standing-policy"
            )
            if not own_standing_root:
                ancestor_id = state.packet.get("parent_task_id")
                while ancestor_id is not None and ancestor_id != actor:
                    ancestor = states.get(ancestor_id)
                    if ancestor is None:
                        raise AiLinkError("acceptance lineage references an unknown ancestor")
                    ancestor_id = ancestor.packet.get("parent_task_id")
                if ancestor_id != actor:
                    raise AiLinkError("only a strict ancestor or standing root may accept a family result")
        state.accepted_results[result_id] = {
            **payload, "accepted_at": record["recorded_at"], "accepted_seq": record["seq"],
        }

    elif event == "remote_terminal_transfer_pending":
        if state.status == "failed":
            if (
                not _recorded_kind(state).codex_on_darwin() or state.terminal_transfer is None
                or (state.failure or {}).get("stage") != "terminal-transfer"
                or state.terminal_transfer.get("attempt") != state.attempt
                or not state.prompt_accepted or state.session is None
                or key != f"transfer-rescue:{state.attempt}"
            ):
                raise AiLinkError("only an accepted failed terminal transfer can be rescued")
            state.failure = None
        if payload["attempt"] != state.attempt or payload["lane"] != state.lane:
            raise AiLinkError("terminal transfer parking differs from the active attempt")
        state.unfinished_transfers.add(state.attempt)
        state.transfer_parked_seq = record["seq"]
        state.terminal_transfer = dict(payload)
        state.lease = None
        state.lease_recovery = None

    elif event == "task_completed":
        state.unfinished_transfers.discard(state.attempt)
        if state.open_questions():
            raise AiLinkError("a task with unanswered questions cannot complete")
        stored = state.results.get(payload["result_id"])
        if stored is None:
            raise AiLinkError(
                "completion must cite a result that was persisted before completion"
            )
        if stored["attempt"] != state.attempt:
            raise AiLinkError("completion cites a result from a different attempt")
        if stored["exit_code"] != payload["exit_code"]:
            raise AiLinkError("completion exit code differs from the persisted result")
        stored_provenance = stored.get("provenance")
        grant = state.packet.get("delegation_authority") or {}
        requires_provenance = state.mode != "dot" and "allowed_target_agents" in grant
        if requires_provenance and stored_provenance is None:
            raise AiLinkError("new inherited completion requires structured result provenance")
        if payload.get("provenance") != stored_provenance:
            raise AiLinkError("completion provenance differs from the persisted result")
        if stored_provenance is not None:
            expected_result_sha = payload["result_sha"] or state.packet["base_sha"]
            if stored_provenance["result_sha"] != expected_result_sha:
                raise AiLinkError("completion result commit differs from persisted provenance")
        missing = [
            challenge for challenge in payload["receipt_ids"] if challenge not in state.receipts
        ]
        if missing:
            raise AiLinkError(
                "completion cites worker receipts that are not in the ledger: "
                + ", ".join(missing)
            )
        state.result = {
            "result_id": payload["result_id"],
            "result_sha": payload["result_sha"],
            "branch": payload["branch"],
            "diff_sha256": payload["diff_sha256"],
            "report_sha256": payload["report_sha256"],
            "exit_code": payload["exit_code"],
            "memory_disclosure": payload["memory_disclosure"],
            "receipt_ids": list(payload["receipt_ids"]),
            "provenance": stored_provenance,
            "completed_at": record["recorded_at"],
        }
        state.lease = None
        state.lease_recovery = None

    elif event == "task_failed":
        if payload["attempt"] != state.attempt:
            raise AiLinkError("failure attempt does not match the current attempt")
        if payload["result_id"] is not None and payload["result_id"] not in state.results:
            raise AiLinkError("failure cites a result that was never persisted")
        if payload["stage"] == "terminal-transfer":
            state.unfinished_transfers.add(state.attempt)
        elif (state.status == "REMOTE_TERMINAL_TRANSFER_PENDING"
              and state.results.get(payload["result_id"], {}).get("attempt") == state.attempt
              and state.result_seq[payload["result_id"]] > state.transfer_parked_seq
              and pro_result_delivered(state, state.results[payload["result_id"]])):
            state.unfinished_transfers.discard(state.attempt)
        state.failure = {
            "reason": payload["reason"],
            "stage": payload["stage"],
            "exit_code": payload["exit_code"],
            "result_id": payload["result_id"],
            "attempt": payload["attempt"],
            "failed_at": record["recorded_at"],
        }
        state.lease = None
        state.lease_recovery = None

    elif event == "task_deferred":
        if payload["attempt"] != state.attempt:
            raise AiLinkError("deferral attempt does not match the claimed attempt")
        # A provider condition refunds the attempt: quota says nothing about the
        # work, so it must not consume the task's budget.
        state.attempt = max(0, state.attempt - 1)
        state.lease = None
        state.lease_recovery = None
        state.session = None
        state.prompt_delivered = False
        state.prompt_accepted = False
        state.prompt_acceptance = None
        state.prompt_delivery_failures = 0
        state.provider_start_failures = 0
        state.provider_start_errors = 0
        state.provider_start_first_error_at = state.provider_start_last_error_at = None
        state.provider_start_detail = None
        state.provider_start_deadline_at = None
        state.enqueued_at = record["recorded_at"]
        state.deferrals.append(
            {
                "provider": payload["provider"],
                "host": payload["host"],
                "classification": payload["classification"],
                "detail": payload["detail"],
                "evidence_sha256": payload["evidence_sha256"],
                "cooldown_until": payload["cooldown_until"],
                "consecutive": payload["consecutive"],
                "lane": payload["lane"],
                "at": record["recorded_at"],
            }
        )

    elif event == "task_reassigned":
        if payload["from_lane"] != state.lane:
            raise AiLinkError("reassignment does not start from the task's current lane")
        if payload["to_lane"] not in state.packet["fallback_lanes"]:
            raise AiLinkError(
                "a task may only move to a lane the owner approved in its packet"
            )
        state.active_lane = payload["to_lane"]
        # A receipt/session from the unavailable provider says nothing about
        # the fallback host. The scheduler obtains fresh target evidence before
        # the already-approved fallback can be claimed.
        state.target_preflight = None
        state.target_preflight_failures = 0
        state.target_preflight_errors = 0
        state.target_preflight_retry_at = None
        state.target_preflight_defer_detail = None
        state.session = None
        state.prompt_delivered = False
        state.prompt_accepted = False
        state.prompt_acceptance = None
        state.prompt_delivery_failures = 0
        state.provider_start_failures = 0
        state.provider_start_errors = 0
        state.provider_start_first_error_at = state.provider_start_last_error_at = None
        state.provider_start_detail = None
        state.provider_start_deadline_at = None

    elif event == "task_retry_requested":
        if payload["lane"] != state.lane:
            raise AiLinkError("a task cannot be retried into a different lane")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("retry attempt number is not the next attempt")
        if payload["attempt"] > state.max_attempts:
            raise AiLinkError("retry exceeds the approved attempt budget")
        state.retry_count += 1
        state.failure = None
        if (linux_cleanup_lane(state) or _recorded_kind(state).codex_on_darwin()
                or (state.terminal_cleanup or {}).get("state") == "completed"):
            state.terminal_cleanup = None
        state.target_preflight = None
        state.target_preflight_failures = 0
        state.target_preflight_errors = 0
        state.target_preflight_retry_at = None
        state.target_preflight_defer_detail = None
        state.delegated_authorization_pending = (
            payload.get("delegated_implement_intent") is True
        )
        state.lease_recovery = None
        state.session = None
        state.prompt_delivered = False
        state.prompt_accepted = False
        state.prompt_acceptance = None
        state.prompt_delivery_failures = 0
        state.provider_start_failures = 0
        state.provider_start_errors = 0
        state.provider_start_first_error_at = state.provider_start_last_error_at = None
        state.provider_start_detail = None
        state.provider_start_deadline_at = None
        state.priority = payload["priority"]
        _reopen_parent(states, state, "prepared", payload["attempt"])

    elif event == "task_requeued":
        if state.approval is None:
            raise AiLinkError("a task without prior approval cannot complete an owner retry")
        if payload["lane"] != state.lane:
            raise AiLinkError("a task cannot be retried into a different lane")
        if payload["attempt"] != state.attempt + 1:
            raise AiLinkError("retry attempt number is not the next attempt")
        if payload["attempt"] > state.max_attempts:
            raise AiLinkError("retry exceeds the approved attempt budget")
        needs_target = (
            _recorded_kind(state).remote_codex()
            or _recorded_kind(state).remote_read_endpoint()
            or (
                _recorded_kind(state).agent_boundary("claude")
                and (state.preflight or {}).get("host") != state.packet["target_host"]
            )
        )
        if needs_target:
            if state.target_preflight is None or not state.target_preflight["ok"]:
                raise AiLinkError("a remote retry cannot queue without a successful target preflight")
            if state.target_preflight["attempt"] != payload["attempt"]:
                raise AiLinkError("retry target preflight names a different attempt")
        state.failure = None
        if (linux_cleanup_lane(state) or _recorded_kind(state).codex_on_darwin()
                or (state.terminal_cleanup or {}).get("state") == "completed"):
            state.terminal_cleanup = None
        # An owner retry is a new provider attempt.  Remote endpoints key it by
        # attempt/token and Claude gets a fresh task session; stale terminal
        # state from the failed attempt must never be adopted.
        state.session = None
        state.prompt_delivered = False
        state.prompt_accepted = False
        state.prompt_acceptance = None
        state.prompt_delivery_failures = 0
        state.provider_start_failures = 0
        state.provider_start_errors = 0
        state.provider_start_first_error_at = state.provider_start_last_error_at = None
        state.provider_start_detail = None
        state.provider_start_deadline_at = None
        state.enqueued_at = record["recorded_at"]
        state.lease_recovery = None
        state.priority = payload["priority"]

    elif event in {"task_cancelled", "waiting_question_expired", "dot_approval_expired"}:
        # The broker supplies recorded_at. A runner cannot backdate the deadline
        # or cancel a question that received an answer after its scan.
        if event == "waiting_question_expired" and not state.waiting_expiry_due(parse_iso(record["recorded_at"])):
            raise AiLinkError("waiting question has not expired")
        if event == "dot_approval_expired":
            from .dot import DOT_APPROVAL_EXPIRED, approval_expired

            if not approval_expired(state, parse_iso(record["recorded_at"])):
                raise AiLinkError("Dot approval has not expired")
            reason = DOT_APPROVAL_EXPIRED
        else:
            reason = payload["reason"]
        state.cancellation = {
            "reason": reason,
            "cancelled_at": record["recorded_at"],
        }
        state.lease = None
        state.lease_recovery = None

    elif event == "task_cancel_requested":
        if payload["attempt"] != state.attempt or payload["lane"] != state.lane:
            raise AiLinkError("cancellation request differs from the active execution")
        state.cancellation = {
            "reason": payload["reason"],
            # Old readers validate cancelled_by against a closed set. Keep the
            # wire actor and derive the actual actor from the reserved reason.
            "cancelled_by": (
                "expiry" if payload["reason"] == QUESTION_UNANSWERED
                and record["idempotency_key"] == f"question-expiry:{state.attempt}"
                else payload["cancelled_by"]
            ),
            "requested_at": record["recorded_at"],
            "attempt": payload["attempt"],
            "lane": payload["lane"],
        }
        # The runner that may currently be executing is fenced immediately;
        # the replacement scheduler owns reconciliation, not the old lease.
        state.lease = None
        state.lease_recovery = None

    elif event == "task_cancel_reconciled":
        if state.cancellation is None:
            raise AiLinkError("cancellation receipt has no owner request")
        if payload["attempt"] != state.cancellation["attempt"]:
            raise AiLinkError("cancellation receipt belongs to another attempt")
        if payload["lane"] != state.cancellation["lane"]:
            raise AiLinkError("cancellation receipt belongs to another lane")
        if payload["remote_state"] == "unconfirmed":
            state.cancellation["reason"] += (
                f"; cancel retry budget exhausted; remote cancellation unconfirmed on {state.lane}; "
                f"remote state may remain dirty; inspect {state.task_id} attempt {state.attempt} before cleanup"
            )
        state.cancellation.update(
            {
                "provider": payload["provider"],
                "remote_state": payload["remote_state"],
                "receipt_sha256": payload["receipt_sha256"],
                "cancelled_at": record["recorded_at"],
            }
        )

    elif event == "terminal_cleanup_requested":
        previously_blocked = (state.terminal_cleanup or {}).get("state") == "blocked"
        previous_cleaned = (state.terminal_cleanup or {}).get("state") == "completed"
        previous_archives = (state.terminal_cleanup or {}).get("salvage")
        previous_expiry = (state.terminal_cleanup or {}).get("expire_attempts")
        previous_failures = int((state.terminal_cleanup or {}).get("failure_count", 0))
        if payload["attempt"] != terminal_cleanup_attempt(state):
            raise AiLinkError("terminal cleanup belongs to another attempt")
        if payload["lane"] != state.lane:
            raise AiLinkError("terminal cleanup belongs to another lane")
        binding = terminal_cleanup_binding(state)
        if binding is None or payload["session_id"] != binding["session_id"]:
            raise AiLinkError("terminal cleanup names a different session")
        if payload["worktree"] != binding["workdir"]:
            raise AiLinkError("terminal cleanup names a different worktree")
        if payload["terminal_status"] != state.status:
            raise AiLinkError("terminal cleanup names a different terminal status")
        state.terminal_cleanup = {
            **payload,
            "state": "pending",
            "requested_at": record["recorded_at"],
            # A fresh owner retry of an already-cleaned attempt can return the
            # same endpoint receipt. Fence replies by the immutable request
            # record, including when two requests share a wall-clock second.
            "request_seq": record["seq"],
            "failure_count": previous_failures,
            "next_retry_at": None,
        }

        if isinstance(previous_archives, list):
            state.terminal_cleanup["salvage"] = previous_archives
        if key.startswith("salvage:"):
            if not _recorded_kind(state).codex_on_darwin() or not previously_blocked:
                raise AiLinkError("salvage requires a blocked macOS cleanup")
            state.terminal_cleanup["salvage"] = True
        if key == pro_expiry_key(state):
            if not previous_cleaned:
                raise AiLinkError("attempt expiry requires a completed Pro cleanup receipt")
        if previous_expiry or key == pro_expiry_key(state):
            state.terminal_cleanup["expire_attempts"] = True

    elif event == "terminal_cleanup_salvaged":
        cleanup = state.terminal_cleanup or {}
        if (cleanup.get("state") != "pending" or cleanup.get("salvage") is not True
                or cleanup.get("request_seq") != payload["request_seq"]
                or cleanup.get("attempt") != payload["attempt"]):
            raise AiLinkError("salvage receipt has no matching owner request")
        cleanup["salvage"] = payload["archives"]

    elif event == "terminal_cleanup_deferred":
        if state.terminal_cleanup is None or state.terminal_cleanup.get("state") != "pending":
            raise AiLinkError("terminal cleanup deferral has no pending cleanup")
        if payload["attempt"] != state.terminal_cleanup["attempt"]:
            raise AiLinkError("terminal cleanup deferral belongs to another attempt")
        if payload["failure_count"] <= state.terminal_cleanup.get("failure_count", 0):
            raise AiLinkError("terminal cleanup failure count did not advance")
        state.terminal_cleanup.update(
            {
                "state": "blocked" if payload["next_retry_at"] is None else "pending",
                "failure_count": payload["failure_count"],
                "next_retry_at": payload["next_retry_at"],
                "detail": payload["detail"],
            }
        )

    elif event == "terminal_cleanup_completed":
        if state.terminal_cleanup is None or state.terminal_cleanup.get("state") != "pending":
            raise AiLinkError("terminal cleanup receipt has no pending cleanup")
        for key in ("attempt", "session_id", "worktree", "terminal_status"):
            if payload[key] != state.terminal_cleanup[key]:
                raise AiLinkError(f"terminal cleanup receipt has a different {key}")
        state.terminal_cleanup.update(
            {
                "state": "completed",
                "completed_at": record["recorded_at"],
                "kzc_title": payload["kzc_title"],
                "receipt_id": payload["receipt_id"],
                "receipt_sha256": payload["receipt_sha256"],
                "next_retry_at": None,
            }
        )

        if "attempt_expiry" in payload:
            state.terminal_cleanup["attempt_expiry"] = payload["attempt_expiry"]

    # Losing scheduler ownership must not make an unanswered question runnable.
    # Preserve the historical allowlisted records' original queued projection.
    waiting_for_answer = (
        event == "lease_expired"
        and state.status == "waiting"
        and bool(state.open_questions())
        and not legacy_waiting_compatibility
    )
    rescue = _rescue_transition(state, event)
    if spec.target is not None and not waiting_for_answer:
        state.status = spec.target
    if rescue:
        _project_rescued_child(states, state, record["recorded_at"])
    if event in EXECUTION_PROGRESS_EVENTS:
        state.last_progress_at = record["recorded_at"]
    state.updated_at = record["recorded_at"]
    state.last_seq = record["seq"]
    state.event_count += 1
    return state


def project(records: Iterable[dict[str, Any]]) -> dict[str, TaskState]:
    states: dict[str, TaskState] = {}
    for record in verified_segment(records):
        apply_event(states, record)
    return states


def extend_projection(
    previous: dict[str, TaskState], records: Iterable[dict[str, Any]]
) -> dict[str, TaskState]:
    """Apply a suffix without changing any previously published task objects."""
    states = dict(previous)
    detached: set[str] = set()
    for record in records:
        if record["event"] in SEGMENT_EVENTS:
            raise AiLinkError("checkpoint records require full segment replay")
        task_id = record["task_id"]
        affected = [task_id]
        if task_id in states and (
            record["event"] == "task_retry_requested" or _rescue_transition(states[task_id], record["event"])
        ):
            # Retry and both ends of rescue may update the parent's link.
            parent_id = states[task_id].packet.get("parent_task_id")
            if parent_id is not None:
                affected.append(str(parent_id))
        for affected_id in affected:
            if affected_id in states and affected_id not in detached:
                states[affected_id] = copy.deepcopy(states[affected_id])
                detached.add(affected_id)
        apply_event(states, record)
        detached.add(task_id)
    return states


def lease_expired(lease: dict[str, Any], now: Any) -> bool:
    return parse_iso(lease["expires_at"], "lease.expires_at") <= now


def queue_order(states: Iterable[TaskState], lane: str) -> list[TaskState]:
    """Queued tasks for one lane, in the order a claimant must take them."""
    queued = [state for state in states if state.status == "queued" and state.lane == lane]
    return sorted(queued, key=lambda state: (state.priority, state.enqueued_at or "", state.task_id))


def lane_busy(states: Iterable[TaskState], lane: str) -> list[TaskState]:
    return [
        state
        for state in states
        if state.status in LANE_SLOT_STATES and state.lane == lane and state.mode != "dot"
    ]
