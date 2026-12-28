"""The long-running side: a scheduler that outlives the client that submitted.

The whole point of the durable queue is that the laptop can close. That only
holds if something keeps draining the lanes — and if *one* stuck lane cannot
stop the others.

A Codex review on the macOS node can hold its connection for the best part of
an hour. A sequential pass over the lanes would let that one call stall every
Claude task on the coordinator.
So `serve()` runs **one worker per lane**, plus one worker for each domestic
source-admission boundary. Every worker has its own loop, backoff and lock:

* `tick()` — one sequential pass over every lane. This is what `runner tick`
  runs by hand, and it is deliberately simple;
* `serve()` — a lane admission thread, task-local remote-call threads,
  source-admission workers for the coordinator and macOS node, and a
  housekeeping loop that recovers expired leases. Killing it mid-task loses
  nothing: the lease expires and the next pass recovers the task;
* the lock is **per lane**, so two schedulers with disjoint lanes coexist and two
  that overlap refuse each other. A lane is owned by exactly one process.

A crash, a restart, a dropped SSH connection and `systemctl restart` are all the
same event to this design — the ledger is the only authority state. A tiny
runner-private cancellation cursor is a losable fairness hint: it can only
choose among tasks the ledger already projects as ``cancelling``. The status
file this writes is a report, never an input: it is never read back to make a
decision.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import signal
import stat
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from .adapters import Executor, LiveExecutor, PlanExecutor
from .broker import BrokerBackend
from .core_profile import CODEX_LINUX, CODEX_MAC, CODEX_MAC_LABEL, COORDINATOR
from .dot import approval_expired
from .engine import DEFAULT_LEASE_SECONDS, Engine, ExecutionOutcome
from .errors import AiLinkError, ConflictError, NotEnabledError
from .lanes import LANES, lane_for
from .ledger import Ledger
from .node_reports import DIRECTORY as NODE_REPORTS, NodeReportTick
from .pushed_results import RESULT_WAIT_SECONDS, reported_end
from .retention import retention_enabled
from .state import TaskState, lane_busy, queue_order
from .util import now_iso, parse_iso


DEFAULT_INTERVAL = 5.0
DEFAULT_IDLE_INTERVAL = 30.0
#: A poll of a running task is only the fallback: the relay reports the end of a
#: turn (108 of 110 in a measured wave), and that is polled at once. Twelve tasks
#: asked twice a minute took most of a coordinator core.
RUNNING_POLL_SECONDS = 90.0
#: The turn has ended and the node is still saving its result.
ENDED_POLL_SECONDS = 30.0
REPORT_POLL_SECONDS = 30.0
REAL_POLL_MAX_AGE = 600.0
START_RETRY_SECONDS = 15.0
PRO_ADMISSION_HEADROOM = 2
#: Preparing a start writes a worktree on the host. Thirteen at once saturated
#: the disk of the macOS host (load above 300 with idle CPUs), so preparations
#: enter a few at a time while the run window stays as large as before.
PRO_MAX_PREPARING = 3
#: Tasks that ended together used to start their successors together: twelve
#: starts at once took the load of the macOS host to 200, the start commands
#: timed out and were repeated. A task stops counting with its first live state.
PRO_MAX_STARTING = 4
# Legacy has no inventory and its nominal single slot is ignored for Darwin
# Codex by both placement and the lane gate. Preserve the 12-way macOS pool.
LEGACY_PRO_PROVIDER_SLOTS = 12
# Lane and source-admission workers wake as one daemon cohort.  Coalescing only
# that near-simultaneous read prevents each worker from independently replaying
# the complete broker ledger while keeping cross-process visibility bounded to
# far less than either the busy or idle polling interval.
SNAPSHOT_COALESCE_SECONDS = 1.0
#: How often expired leases are recovered. Independent of the lane loops: reaping
#: is global work and must keep happening while every lane is busy.
DEFAULT_REAP_INTERVAL = 60.0
TERMINAL_TRANSFER_RETRY_BASE = 30.0
TERMINAL_TRANSFER_RETRY_MAX = 15 * 60.0
#: A healthy idle lane publishes at least once per ``DEFAULT_IDLE_INTERVAL``.
#: Two missed idle publications plus one normal tick is a bounded indication
#: that retry telemetry no longer describes a live scheduler.
RUNNER_STATUS_FRESH_SECONDS = (2 * DEFAULT_IDLE_INTERVAL) + DEFAULT_INTERVAL
STATUS_FILE = "runner-status.json"
CANCELLATION_CURSOR_DIR = "scheduler-cursors"
CANCELLATION_CURSOR_WARNING_INTERVAL = 5 * 60.0
CANCELLATION_CURSOR_TEMP_STALE_SECONDS = 60 * 60.0
CANCELLATION_CURSOR_TEMP_SCAN_LIMIT = 64
CANCELLATION_CURSOR_TEMP_REMOVE_LIMIT = 8
# Discover archived macOS attempts at startup and daily. Pending requests use
# the normal retry queue.
PRO_RETENTION_SCAN_INTERVAL = 24 * 60 * 60
# The installed unit may outlive a package rollback by a few moments. Keep this
# tiny unit-owned vocabulary independent of LANES so one additive lane in a
# newer unit cannot crash-loop every historical lane when that package member
# has already rolled back. Unknown names outside this set still fail closed.
UNIT_OPTIONAL_LANES = frozenset({lane_for("codex", CODEX_LINUX)})
ADMISSION_SOURCE_HOSTS = (COORDINATOR, CODEX_MAC)


@dataclass
class TickReport:
    started_at: str
    launched: bool = False
    recovered: list[str] = field(default_factory=list)
    outcomes: list[ExecutionOutcome] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    result_waits: dict[str, float | None] = field(default_factory=dict)
    report_poll_deadline: float | None = None

    @property
    def busy(self) -> bool:
        """Did anything actually move?

        A poll of a provider that is still working is not progress. Counting it
        as busy would put the lane on the short interval and hammer a 50-minute
        Codex run every five seconds for an answer it has already given.
        """
        progressed = [
            outcome
            for outcome in self.outcomes
            if outcome.status not in {"running", "cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"}
        ]
        return bool(self.launched or self.recovered or progressed or self.errors)

    @property
    def pending(self) -> list[ExecutionOutcome]:
        return [outcome for outcome in self.outcomes if outcome.status == "running"]

    def to_json(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "recovered": list(self.recovered),
            "acted": [outcome.to_json() for outcome in self.outcomes],
            "errors": list(self.errors),
        }


class Scheduler:
    def __init__(
        self,
        engine: Engine,
        executor_factory: Callable[[], Executor] | None = None,
        *,
        lanes: Sequence[str] | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        interval: float = DEFAULT_INTERVAL,
        idle_interval: float = DEFAULT_IDLE_INTERVAL,
        reap_interval: float = DEFAULT_REAP_INTERVAL,
        terminal_transfer_retry_base: float = TERMINAL_TRANSFER_RETRY_BASE,
        terminal_transfer_retry_max: float = TERMINAL_TRANSFER_RETRY_MAX,
        monotonic: Callable[[], float] = time.monotonic,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.engine = engine
        self.executor_factory = executor_factory or PlanExecutor
        self.log = log or (lambda message: None)
        # The lane set comes from the generation the engine resolved, so a
        # scheduler started after a new inventory was activated serves the lanes
        # that generation defines — and one started before it keeps serving the
        # old set until it is restarted. Both are correct; neither is silent.
        known = {*LANES, *engine.topology.lanes}
        self._known_lanes = frozenset(known)
        requested = list(lanes) if lanes else sorted(engine.topology.lanes)
        unavailable_optional = [
            lane for lane in requested if lane not in known and lane in UNIT_OPTIONAL_LANES
        ]
        for lane in unavailable_optional:
            self.log(
                f"ai-link scheduler skipping optional unit lane {lane}: "
                "the installed package/topology generation does not define it"
            )
        for lane in requested:
            if lane not in known and lane not in UNIT_OPTIONAL_LANES:
                raise AiLinkError(f"unknown lane: {lane}")
        # A packaged inventory-only lane is vocabulary, not capacity. Keeping
        # it out of the worker set until a verified generation contains it is
        # what makes rolling old/new control packages fail closed.
        self.lanes = [
            lane for lane in requested
            if lane in known
            if not engine._inventory_only(lane) or lane in engine.topology.lanes
        ]
        self.lease_seconds = lease_seconds
        self.interval = interval
        self.idle_interval = idle_interval
        self.reap_interval = reap_interval
        if terminal_transfer_retry_base <= 0:
            raise AiLinkError("terminal transfer retry base must be positive")
        if terminal_transfer_retry_max < terminal_transfer_retry_base:
            raise AiLinkError("terminal transfer retry maximum is below its base")
        self.terminal_transfer_retry_base = terminal_transfer_retry_base
        self.terminal_transfer_retry_max = terminal_transfer_retry_max
        self._monotonic = monotonic
        self._next_pro_retention_scan = 0.0
        self._pro_expiry_candidates: set[str] = set()
        self._last_transport_publish = float("-inf")
        self._stop = threading.Event()
        self._lane_wake = {lane: threading.Event() for lane in self.lanes}
        self._admission_wake = {host: threading.Event() for host in ADMISSION_SOURCE_HOSTS}
        # Only serve() detaches slow, task-local remote calls. The lane owner
        # keeps its flock until every call has returned and its leases are safe
        # to release; tick() remains the synchronous observation boundary.
        self._background_lock = threading.Lock()
        #: task_id -> monotonic time before which a quiet remote run is not re-polled.
        self._next_poll: dict[str, float] = {}
        self._last_real_poll: dict[str, dict[str, float]] = {lane: {} for lane in self.lanes}
        self._report_poll_after: dict[str, dict[str, float]] = {lane: {} for lane in self.lanes}
        self._report_poll_counts = Counter()
        #: Tasks whose poll waits for the node to send the result by itself.
        self._result_waits: set[str] = set()
        self._background: dict[str, dict[tuple[str, str], threading.Thread]] = {
            lane: {} for lane in self.lanes
        }
        self._background_done: dict[str, set[tuple[str, str]]] = {
            lane: set() for lane in self.lanes
        }
        self._background_reports: dict[str, list[TickReport]] = {
            lane: [] for lane in self.lanes
        }
        self._snapshot_lock = threading.Lock()
        self._snapshot_cache: dict[str, TaskState] | None = None
        self._snapshot_cache_at: float | None = None
        self._status_lock = threading.Lock()
        self._status: dict[str, Any] = {}
        #: Why the macOS window refused work on the last pass (status only).
        self._admission_context: dict[str, dict[str, Any]] = {}
        self._admission_wait: dict[str, str | None] = {}
        self._admission_wait_kind: dict[str, Any] = {}
        self._terminal_transfer_lock = threading.Lock()
        self._terminal_transfer_retries: dict[str, dict[str, Any]] = {}
        self._terminal_transfer_cursor: dict[str, str] = {}
        self._cancellation_lock = threading.Lock()
        self._cancellation_cursor: dict[str, str] = {}
        self._cancellation_retries: dict[str, dict[str, Any]] = {}
        self._cancellation_cursor_warning_at: dict[str, float] = {}
        self._started_at = now_iso()

    # ------------------------------------------------------------------
    # one pass
    # ------------------------------------------------------------------

    def _coalesced_snapshot(self, *, fresh: bool = False) -> dict[str, TaskState]:
        """Share one immutable projection across a worker wake-up cohort.

        The cache is never authoritative: all mutations retain their own fresh
        broker transaction/CAS.  Holding the lock through the one replay avoids
        a cold-cache stampede.  A backwards monotonic clock is treated as an
        expired entry, and every known mutation requests a fresh projection.
        """
        with self._snapshot_lock:
            now = self._monotonic()
            age = (
                None
                if self._snapshot_cache_at is None
                else now - self._snapshot_cache_at
            )
            if (
                not fresh
                and self._snapshot_cache is not None
                and age is not None
                and 0 <= age < SNAPSHOT_COALESCE_SECONDS
            ):
                return self._snapshot_cache
            states = self.engine.snapshot()
            self._snapshot_cache = states
            self._snapshot_cache_at = self._monotonic()
            return states

    def tick(self) -> TickReport:
        report = TickReport(started_at=now_iso())
        try:
            report.recovered = self.engine.reap()
        except AiLinkError as error:
            report.errors.append({"stage": "reap", "detail": str(error)})
            return report
        # Family intent is not a task until its source checkout has answered
        # through the host-native boundary.  Drain at most one per host/tick so
        # attestation cannot starve leases or provider polling.
        source_hosts = (
            ADMISSION_SOURCE_HOSTS
            if isinstance(self.engine.control, BrokerBackend)
            else ()
        )
        for source_host in source_hosts:
            try:
                admitted = self.engine.process_agent_admission(
                    source_host, self.executor_factory()
                )
                if admitted is not None:
                    report.outcomes.append(admitted)
            except AiLinkError as error:
                report.errors.append(
                    {"stage": f"agent-admission:{source_host}", "detail": str(error)}
                )
        # A manual tick is an explicit observation boundary.  Refresh once,
        # then let every sequential lane share that exact generation.
        self._coalesced_snapshot(fresh=True)
        for lane in self.lanes:
            if self._stop.is_set():
                break
            self._drain_lane(lane, report, chain_admission=False)
        return report

    def _drain_lane(
        self, lane: str, report: TickReport, *, chain_admission: bool = True,
        background: bool = False,
    ) -> dict[str, TaskState]:
        """Drain one lane from one projection, refreshing after mutations.

        Share the projection across selectors to avoid repeated replays of
        the broker ledger. Each mutation revalidates the candidate in its own
        authoritative transaction. Refresh the projection after each outcome
        before a later selector may act.
        """
        # Keep completed task ids reserved for this entire pass.  Otherwise a
        # remote call can finish after the projection is read, be pruned by a
        # selector below, and be started again from that stale projection.
        with self._background_lock:
            pruned = self._prune_background(lane) if background else False
        states = self._coalesced_snapshot(fresh=pruned)
        node_reports = None
        if self.engine._codex_on_darwin(lane):
            node_reports = NodeReportTick(self.engine._node_state_dir() / NODE_REPORTS)
            with self._background_lock:
                reserved = {task for _, task in self._background[lane]}
                for times in (self._last_real_poll[lane], self._report_poll_after[lane]):
                    for task in times.keys() - reserved:
                        current = states.get(task)
                        if current is None or current.status != "running" or current.lane != lane:
                            times.pop(task)
            states = self._drain_dot(lane, states, report, background=background)
        parked = self.engine.terminal_transfer_pending(lane, states=states)
        # One transfer per lane at a time, but never let its remote read hold
        # up unrelated admission or a running provider's heartbeat.
        transfer_busy = background and self._background_has_kind(lane, "transfer")
        parked = [state for state in parked if not self._background_has_task(lane, state.task_id)] if background else parked
        selected = None if transfer_busy else self._select_due_terminal_transfer(lane, parked)
        if selected is not None:
            def transfer(result: TickReport) -> None:
                try:
                    with self._terminal_transfer_lock:
                        attempts = int(self._terminal_transfer_retries.get(selected.task_id, {}).get("attempts", 0))
                    result.outcomes.append(self.engine.reconcile_terminal_transfer(
                        selected.task_id, self.executor_factory(),
                        **({"retry_attempts": attempts} if attempts >= 20 else {}),
                    ))
                except Exception as error:  # noqa: BLE001 - retain durable backoff on adapter errors
                    detail = (
                        str(error) if isinstance(error, AiLinkError)
                        else f"unexpected {type(error).__name__} during transfer reconciliation"
                    )
                    result.errors.append({"stage": f"terminal-transfer:{lane}", "detail": detail})
                finally:
                    # The summary can say running while the durable task is
                    # still parked; retry state follows the ledger.
                    self._record_terminal_transfer_retry_from_durable(selected.task_id)

            if background:
                self._start_background(lane, "transfer", selected.task_id, transfer)
            else:
                transfer(report)
                states = self._coalesced_snapshot(fresh=True)
        cleanup = self._pending_cleanup(lane, states)
        if cleanup and self.engine._codex_on_darwin(lane):
            self._start_pro_cleanup(lane, cleanup)
        elif cleanup:
            try:
                report.outcomes.append(
                    self.engine.reconcile_terminal_cleanup(
                        cleanup[0].task_id, self.executor_factory()
                    )
                )
            except AiLinkError as error:
                report.errors.append({"stage": f"cleanup:{lane}", "detail": str(error)})
            states = self._coalesced_snapshot(fresh=True)
        cancelling = self.engine.cancellation_pending(lane, states=states)
        if background:
            # A task still in an execute/transfer/cancel call cannot safely
            # enter a second remote operation, even after owner cancellation.
            cancelling = [state for state in cancelling
                          if not self._background_has_task(lane, state.task_id)]
        selected_cancel = self._select_cancellation(lane, cancelling)
        if selected_cancel is not None:
            def cancel(result: TickReport) -> None:
                try:
                    with self._terminal_transfer_lock:
                        retry = self._cancellation_retries.get(selected_cancel.task_id, {})
                    result.outcomes.append(
                        self.engine.reconcile_cancel(
                            selected_cancel.task_id, self.executor_factory(),
                            **({"retry_attempts": retry["attempts"]} if retry.get("attempts", 0) >= 20 else {}),
                        )
                    )
                except AiLinkError as error:
                    result.errors.append({"stage": f"cancel:{lane}", "detail": str(error)})
                finally:
                    self._record_terminal_transfer_retry(
                        selected_cancel.task_id, "cancelling", cancellation=True
                    )

            if background:
                self._start_background(lane, "cancel", selected_cancel.task_id, cancel)
            else:
                cancel(report)
            # Cancellation is independent work. A temporarily unreachable
            # provider must not starve polling/heartbeat of other sessions in
            # the same lane on the coordinator.
            if not background:
                states = self._coalesced_snapshot(fresh=True)
        # Resume before claiming: work already in flight has a lease running
        # against it. A slow target preflight is optional new work and must
        # never delay polling/heartbeat for an already accepted provider run.
        def poll_running(states: dict[str, TaskState]) -> dict[str, TaskState]:
            resumable = [state for state in self.engine.resumable(lane, states=states) if state.mode != "dot"]
            acted = False
            for state in resumable:
                if self._stop.is_set():
                    break
                task = state.task_id
                in_share = node_reports is not None and node_reports.includes(task)
                if background and in_share and self._background_has_task(lane, task):
                    continue
                if self.engine._remote_codex(lane) and not self._poll_due(
                    state, report.result_waits, pace=background, node_reports=node_reports,
                ):
                    deadline = self._report_poll_after[lane].get(task)
                    if deadline is not None:
                        previous = report.report_poll_deadline
                        report.report_poll_deadline = deadline if previous is None else min(previous, deadline)
                    continue
                if in_share:
                    with self._status_lock:
                        self._report_poll_counts["real"] += 1
                        reason = node_reports.real_reasons.pop(task, None)
                        if reason is not None:
                            self._report_poll_counts[reason] += 1
                if background:
                    self._start_background(
                        lane, "execute", state.task_id,
                        lambda result, task_id=state.task_id: self._execute(task_id, lane, result),
                        retry_state=state,
                    )
                else:
                    self._execute(state.task_id, lane, report)
                acted = True
            return self._coalesced_snapshot(fresh=True) if acted and not background else states

        states = poll_running(states)
        if self._stop.is_set():
            return states
        cleanup = self._pending_cleanup(lane, states)
        if cleanup and self.engine._codex_on_darwin(lane):
            self._start_pro_cleanup(lane, cleanup)
        elif cleanup:
            try:
                report.outcomes.append(
                    self.engine.reconcile_terminal_cleanup(
                        cleanup[0].task_id, self.executor_factory()
                    )
                )
            except AiLinkError as error:
                report.errors.append({"stage": f"cleanup:{lane}", "detail": str(error)})
            states = self._coalesced_snapshot(fresh=True)
        # A terminal Claude process still consumes RAM and a permit on the
        # coordinator. Poll already-running work above, but do not admit fresh work
        # until the exact pending cleanup succeeds. A transient inspect failure
        # therefore cannot cause either a blind stop or capacity overcommit.
        if self.engine._agent_boundary(lane) and self.engine.terminal_cleanup_outstanding(lane, states=states):
            return states
        # Local ledger steps (recovery of a stranded receipt, consumption of a
        # ready owner authorization, readoption of an expired lease) do not touch
        # the remote host, so a transport cooldown must not hold them back.
        # Preserve priority of already-ready authorization over remote work.
        def finalize_one(candidates: list[TaskState]) -> bool:
            for candidate in candidates:
                try:
                    state = self.engine.finalize_preauthorized(candidate.task_id)
                except AiLinkError as error:
                    report.errors.append({"stage": f"preauthorize:{lane}",
                                          "detail": f"{candidate.task_id}: {error}"})
                    continue
                report.outcomes.append(ExecutionOutcome(
                    state.task_id, state.status, None, None,
                    "exact owner preauthorization became runnable",
                ))
                return True
            return False

        ready = self.engine.preauthorized_ready(lane, states=states)
        finalized = finalize_one(ready)
        if ready:
            states = self._coalesced_snapshot(fresh=True)
            if finalized and not chain_admission:
                self._note_admission_wait(lane, 0)
                return states
            states = poll_running(states)
        if not finalized:
            for candidate in self.engine.recoverable_target_preflights(lane, states=states):
                try:
                    state = self.engine.recover_target_preflight(
                        candidate.task_id,
                        expected_digest=candidate.target_preflight["receipt_sha256"],
                    )
                except AiLinkError as error:
                    report.errors.append(
                        {"stage": f"preflight-recover:{lane}", "detail": str(error)}
                    )
                    continue
                report.outcomes.append(ExecutionOutcome(
                    state.task_id, state.status, None, None,
                    "recovered interrupted target preflight",
                ))
                states = self._coalesced_snapshot(fresh=True)
                break
        # Proposals are durable before approval, but approval is impossible
        # until the actual target has issued a receipt for this exact attempt.
        preflightable = (self.engine.preflightable(lane, states=states)
                         if background or not finalized else [])
        pro_admission = self.engine._codex_on_darwin(lane)
        # The window is computed once per pass and then spent locally: every
        # start and every preflight below takes one place from it.
        window = self._pro_admission_window(lane, states) if pro_admission else None
        waiting_for_window = 0
        if pro_admission:
            # Stable sort preserves ledger order for prepares in the same second.
            preflightable.sort(key=self._admission_order)
        if preflightable and not background and not self._admission_transport_wait(lane, "prepare"):
            # A task awaiting the owner's decision gets its receipt even on a
            # full macOS node, or the owner could never approve fresh work.
            candidate = (
                preflightable[0] if window is None or window > 0
                else next((s for s in preflightable if self._awaits_owner(s)), None)
            )
            if candidate is None:
                waiting_for_window += len(preflightable)
            else:
                try:
                    report.outcomes.append(
                        self.engine.target_preflight(candidate.task_id, self.executor_factory())
                    )
                except AiLinkError as error:
                    report.errors.append({"stage": f"preflight:{lane}", "detail": str(error)})
                    self._note_admission_wait(lane, 0)
                    return self._coalesced_snapshot(fresh=True)
                states = self._coalesced_snapshot(fresh=True)
                if not chain_admission:
                    self._note_admission_wait(lane, 0)
                    return states
                states = poll_running(states)
        # Remove the idle sleeps between admission stages, not the running-task
        # polling boundaries: remote preflight may consume most of a lease.
        if self._stop.is_set() or (self.engine._agent_boundary(lane) and self.engine.terminal_cleanup_outstanding(lane, states=states)):
            return states
        if not ready and finalize_one(self.engine.preauthorized_ready(lane, states=states)):
            states = self._coalesced_snapshot(fresh=True)
            if not chain_admission:
                self._note_admission_wait(lane, waiting_for_window)
                return states
            states = poll_running(states)
        if self._stop.is_set() or (self.engine._agent_boundary(lane) and self.engine.terminal_cleanup_outstanding(lane, states=states)):
            return states
        # Claim is an authoritative transaction and revalidates the candidate.
        # If this immutable projection contains no queued candidate, avoid a
        # second full-ledger replay merely to prove the same empty answer. A
        # task appended immediately afterwards is picked up on the next bounded
        # idle tick, exactly like a task appended just after an empty claim.
        queued = [state for state in queue_order(states.values(), lane) if state.mode != "dot"]
        if not (queued or (background and preflightable)):
            self._note_admission_wait(lane, waiting_for_window)
            return states
        if background:
            # Each claim is its own authoritative transaction. Reuse this
            # advisory projection for independent macOS candidates instead of
            # replaying the whole lane and publishing status once per launch.
            remaining = window if window is not None else len(queued) + len(preflightable)
            preflight_ids = {state.task_id for state in preflightable}
            # Starts and receipts compete for one window in one order: an
            # urgent prepare must not wait behind a tail of routine starts.
            # A queued task still lacking its next receipt is a preflight here.
            candidates = [("preflight", state) for state in preflightable] + [
                ("claim", state) for state in queued if state.task_id not in preflight_ids
            ]
            if pro_admission:
                # On a tie a task already holding its receipt starts first.
                candidates.sort(key=lambda item: (*self._admission_order(item[1]),
                                                  item[0] == "preflight"))
            owner_extra = pro_admission and not any(
                self._awaits_owner(states[task_id])
                for task_id in self._background_task_ids(lane, "preflight")
                if task_id in states
            )
            # Starts of ready tasks spend only the window; preparations also
            # spend this smaller budget, so they never write many worktrees at once.
            preparing_left = (PRO_MAX_PREPARING - len(self._background_task_ids(lane, "preflight"))
                              if pro_admission else len(preflightable))
            starting_left = (PRO_MAX_STARTING - self._starting(lane, states)
                             if pro_admission else len(queued))
            changed = False
            for kind, candidate in candidates:
                if self._stop.is_set():
                    break
                if self._background_has_task(lane, candidate.task_id):
                    continue
                # Reclaiming an expired lease adopts an existing attempt: it is
                # a local transaction and takes no new place on the host.
                recovery = kind == "claim" and candidate.lease_recovery is not None
                if not recovery and self._admission_transport_wait(
                        lane, "prepare" if kind == "preflight" else "start"):
                    continue
                extra = False
                if not recovery and remaining <= 0:
                    if kind == "preflight" and owner_extra and self._awaits_owner(candidate):
                        extra = True
                    else:
                        waiting_for_window += 1
                        continue
                if kind == "claim" and not recovery and starting_left <= 0:
                    waiting_for_window += 1
                    continue
                if kind == "preflight" and not extra and preparing_left <= 0:
                    waiting_for_window += 1
                    continue
                if kind == "preflight":
                    if not extra:
                        preparing_left -= 1
                    self._start_background(
                        lane, "preflight", candidate.task_id,
                        lambda result, task_id=candidate.task_id: result.outcomes.append(
                            self.engine.target_preflight(task_id, self.executor_factory())
                        ),
                    )
                    if extra:
                        owner_extra = False
                    else:
                        remaining -= 1
                    changed = True
                    continue
                try:
                    self.engine._require_target_preflight(candidate)
                except AiLinkError:
                    # A retry may still be obtaining its next exact receipt.
                    continue
                except Exception as error:  # noqa: BLE001 - one malformed candidate is local
                    report.errors.append({
                        "stage": f"claim:{lane}",
                        "detail": f"{candidate.task_id}: unexpected {type(error).__name__} during preflight check",
                    })
                    continue
                try:
                    claimed = self.engine.claim(
                        lane, lease_seconds=self.lease_seconds, task_id=candidate.task_id
                    )
                except Exception as error:  # noqa: BLE001 - preserve peer admission
                    detail = (str(error) if isinstance(error, AiLinkError)
                              else f"unexpected {type(error).__name__} during claim")
                    report.errors.append({"stage": f"claim:{lane}",
                                          "detail": f"{candidate.task_id}: {detail}"})
                    continue
                if claimed is None:
                    continue
                changed = True
                if self._stop.is_set():
                    # The lane's finally block releases this owned lease after
                    # all already-running provider calls have joined.
                    break
                if claimed.status != "claimed":
                    report.errors.append({
                        "stage": f"claim:{lane}",
                        "detail": f"{claimed.task_id} did not start: {claimed.status}"
                        + (f" — {claimed.failure['reason']}" if claimed.failure else ""),
                    })
                    continue
                # Failed local claim checks (e.g. scope conflicts) consume no
                # host capacity; only an actual new start does.
                if not recovery:
                    remaining -= 1
                    starting_left -= 1
                try:
                    self._start_background(
                        lane, "execute", claimed.task_id,
                        lambda result, task_id=claimed.task_id: self._execute(task_id, lane, result),
                        retry_state=claimed,
                    )
                except Exception as error:  # noqa: BLE001 - owned claim resumes next pass
                    report.errors.append({
                        "stage": f"execute:{lane}",
                        "detail": f"{claimed.task_id}: unexpected {type(error).__name__} starting worker",
                    })
                    continue
                report.launched = True
            self._note_admission_wait(lane, waiting_for_window)
            return self._coalesced_snapshot(fresh=True) if changed else states
        claim_args = {"include_dot": False} if any(
            state.mode == "dot" and state.status == "queued" for state in states.values()
        ) else {}
        if pro_admission and (window == 0 or self._admission_transport_wait(lane, "start")):
            recovery = next((s for s in queued if s.lease_recovery is not None), None)
            if recovery is None:
                if window == 0:
                    waiting_for_window += len(queued)
                self._note_admission_wait(lane, waiting_for_window)
                return states
            claim_args["task_id"] = recovery.task_id
        self._note_admission_wait(lane, waiting_for_window)
        try:
            claimed = self.engine.claim(lane, lease_seconds=self.lease_seconds, **claim_args)
        except AiLinkError as error:
            report.errors.append({"stage": f"claim:{lane}", "detail": str(error)})
            return states
        if claimed is None:
            return states
        if claimed.status != "claimed":
            # The claim ran and the task did not start: drift, a failed
            # preflight, an exhausted budget. That is a decision worth seeing,
            # not a quiet return — it is exactly the case where a queue looks
            # stuck for no visible reason.
            report.errors.append(
                {
                    "stage": f"claim:{lane}",
                    "detail": (
                        f"{claimed.task_id} did not start: {claimed.status}"
                        + (f" — {claimed.failure['reason']}" if claimed.failure else "")
                    ),
                }
            )
            return self._coalesced_snapshot(fresh=True)
        # Starting a detached provider is progress, unlike polling that same
        # running provider. Do not impose an idle delay on the next launch.
        report.launched = True
        self._execute(claimed.task_id, lane, report)
        return self._coalesced_snapshot(fresh=True)

    def _drain_dot(self, lane, states, report, *, background):
        """Short transports reuse the regular lease without occupying model capacity."""
        if self._stop.is_set() or (background and self._background_has_kind(lane, "dot")):
            return states
        candidates = [state for state in states.values() if state.mode == "dot" and state.lane == lane]
        if not candidates:
            return states
        expired = next((state for state in candidates
                        if approval_expired(state, self.engine._clock())), None)
        if expired is not None:
            try:
                self.engine.expire_dot_approval(expired.task_id)
            except AiLinkError as error:
                report.errors.append({"stage": "dot", "detail": str(error)})
            return self._coalesced_snapshot(fresh=True)
        current = next((state for state in self.engine.resumable(lane, states=states)
                        if state.mode == "dot"), None)
        queued = next((state for state in candidates if state.status == "queued"), None)
        lookup = next((state for state in candidates if state.dot_lookup_seq), None)
        selected = current or queued or lookup
        if selected is None:
            return states

        def run_dot(result):
            try:
                if selected is lookup:
                    self.engine.reconcile_dot_lookup(selected.task_id, self.executor_factory())
                    return
                if selected is queued:
                    claimed = self.engine.claim(lane, lease_seconds=self.lease_seconds,
                                                task_id=selected.task_id)
                    if claimed is None or claimed.status != "claimed":
                        return
                    result.launched = True
                self._execute(selected.task_id, lane, result)
            except AiLinkError as error:
                result.errors.append({"stage": "dot", "detail": str(error)})

        if background:
            self._start_background(lane, "dot", selected.task_id, run_dot)
            return states
        run_dot(report)
        return self._coalesced_snapshot(fresh=True)

    def _admission_transport_wait(self, lane: str, admission: str | None = None) -> bool:
        return (self.engine._codex_on_darwin(lane)
                and LiveExecutor.transport_waiting(self.engine.topology.lane(lane).host, admission))

    @staticmethod
    def _admission_order(state: TaskState) -> tuple[int, str]:
        priority = state.priority
        if state.status == "prepared" and state.run_authorization is not None:
            priority = state.run_authorization.get("priority", priority)
        return priority, state.enqueued_at or state.created_at

    @staticmethod
    def _awaits_owner(state: TaskState) -> bool:
        """The owner's "run this task?" card: approval needs this receipt."""
        return (state.status == "prepared" and state.run_authorization is None
                and state.approval is None and not state.delegated_authorization_pending)

    @staticmethod
    def _finalizing(state: TaskState) -> bool:
        """The provider run has ended; only local result collection remains."""
        if state.status == "needs_finalize":
            return True
        live = state.live or {}
        return (state.status == "running" and state.prompt_accepted
                and live.get("attempt") == state.attempt
                and live.get("phase") in {"completed", "failed", "interrupted"})

    @staticmethod
    def _starting(lane: str, states: dict[str, TaskState]) -> int:
        """Claimed tasks whose model has shown no sign of life yet."""
        return sum(1 for s in states.values()
                   if s.status in {"claimed", "running"} and s.lane == lane and s.mode != "dot"
                   and not s.prompt_accepted and (s.live or {}).get("attempt") != s.attempt)

    def _pro_occupied(self, lane: str, states: dict[str, TaskState]) -> set[str]:
        occupied = {s.task_id for s in lane_busy(states.values(), lane)
                    if not self._finalizing(s)}
        occupied.update(s.task_id for s in states.values()
                        if s.status == "queued" and s.lease_recovery is not None and s.lane == lane and s.mode != "dot")
        return occupied

    def _pro_capacity(self, lane: str) -> tuple[int, str | None]:
        """Host places for the window; never stricter than the legacy pool."""
        note = None
        try:
            topology = self.engine.topology.live()
        except Exception as error:  # noqa: BLE001 - a node-log read must not stop the pass
            topology = self.engine.topology
            note = f"ёмкость из закреплённой topology: {type(error).__name__}: {error}"
        capacity = LEGACY_PRO_PROVIDER_SLOTS if topology.legacy else topology.capacity(lane)
        # A drained lane stays closed. Otherwise the generation's nominal count
        # (a legacy projection says 1) must not shrink the 12-way macOS pool.
        return (max(capacity, LEGACY_PRO_PROVIDER_SLOTS) if capacity > 0 else 0), note

    def _pro_admission_window(self, lane: str, states: dict[str, TaskState]) -> int:
        capacity, note = self._pro_capacity(lane)
        occupied = self._pro_occupied(lane, states)
        preparing = [task_id for task_id in self._background_task_ids(lane, "preflight")
                     if task_id not in occupied]
        # One receipt for a task awaiting the owner is granted over the window.
        owner = [task_id for task_id in preparing
                 if task_id in states and self._awaits_owner(states[task_id])]
        counted = len(preparing) - (1 if owner else 0)
        size = capacity + PRO_ADMISSION_HEADROOM if capacity > 0 else 0
        with self._status_lock:
            self._admission_context[lane] = {
                "occupied": len(occupied), "preparing": len(preparing),
                "window": size, "note": note,
            }
        return max(0, size - len(occupied) - counted)

    def _note_admission_wait(self, lane: str, waiting: int) -> None:
        """Explain a refused window in the lane status; log only a new reason."""
        with self._status_lock:
            context = self._admission_context.get(lane) or {}
            note = context.get("note")
            if waiting:
                reason = (f"ждёт места на {CODEX_MAC_LABEL}: "
                          f"занято {context.get('occupied', 0)}, "
                          f"в подготовке {context.get('preparing', 0)}, "
                          f"окно {context.get('window', 0)}")
                detail = f"{reason}; задач ждёт: {waiting}" + (f"; {note}" if note else "")
                kind = ("window", note)
            elif note:
                detail, kind = note, ("note", note)
            else:
                detail, kind = None, None
            self._admission_wait[lane] = detail
            changed = kind != self._admission_wait_kind.get(lane)
            self._admission_wait_kind[lane] = kind
        if changed and detail:
            self.log(f"[{lane}] {detail}")

    def _select_cancellation(
        self, lane: str, cancelling: Sequence[TaskState]
    ) -> TaskState | None:
        """Round-robin durable cancellations so an unreachable head cannot starve peers."""
        ordered = sorted(cancelling, key=lambda state: (state.updated_at, state.task_id))
        with self._terminal_transfer_lock:
            ordered = [state for state in ordered if self._monotonic() >=
                       self._cancellation_retries.get(state.task_id, {}).get("next_retry_monotonic", 0)
                       or (self.engine._clock() - parse_iso(state.cancellation["requested_at"])).total_seconds() >= 7200]
        if not ordered:
            return None
        with self._cancellation_lock:
            task_ids = [state.task_id for state in ordered]
            cursor = self._cancellation_cursor.get(lane)
            if cursor is None:
                cursor = self._read_cancellation_cursor(lane)
            index = (task_ids.index(cursor) + 1) % len(ordered) if cursor in task_ids else 0
            selected = ordered[index]
            # Advance before the remote call: errors and timeouts get one turn,
            # then the next durable cancellation is attempted on the next tick
            # even if a fresh Scheduler/Engine instance owns that tick.
            self._cancellation_cursor[lane] = selected.task_id
            self._write_cancellation_cursor(lane, selected.task_id)
            return selected

    def cancellation_cursor_path(self, lane: str) -> Path:
        """Runner-private fairness hint; never a source of task authority."""
        if lane not in self._known_lanes or re.fullmatch(
            r"[a-z][a-z0-9-]{1,62}", lane
        ) is None:
            raise AiLinkError(f"unknown or unsafe cancellation lane: {lane}")
        return self.engine.store.root / CANCELLATION_CURSOR_DIR / f"{lane}.cursor"

    def _cancellation_cursor_directory(self, *, create: bool) -> Path:
        """Return the private cursor directory only when its boundary is intact."""
        directory = self.engine.store.root / CANCELLATION_CURSOR_DIR
        if create:
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
        info = os.lstat(directory)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise PermissionError(
                errno.EPERM,
                "cancellation cursor directory must be an owned 0700 directory",
                directory,
            )
        return directory

    def _read_cancellation_cursor(self, lane: str) -> str | None:
        target = self.cancellation_cursor_path(lane)
        try:
            self._cancellation_cursor_directory(create=False)
            descriptor = os.open(
                target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            )
        except OSError:
            return None
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or info.st_size > 128
            ):
                return None
            raw = os.read(descriptor, 129)
        except OSError:
            return None
        finally:
            os.close(descriptor)
        try:
            value = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            return None
        return value if value.startswith("task-") and len(value) <= 64 else None

    def _cleanup_cancellation_cursor_temps(self, directory: Path, lane: str) -> None:
        """Remove a bounded number of old, owned temp files from the private dir."""
        pattern = re.compile(rf"\.{re.escape(lane)}\.cursor\.\d+\.\d+\.tmp")
        removed = 0
        now = time.time()
        directory_descriptor: int | None = None
        try:
            directory_descriptor = os.open(
                directory,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
            with os.scandir(directory) as entries:
                for scanned, entry in enumerate(entries):
                    if scanned >= CANCELLATION_CURSOR_TEMP_SCAN_LIMIT:
                        break
                    if removed >= CANCELLATION_CURSOR_TEMP_REMOVE_LIMIT:
                        break
                    if pattern.fullmatch(entry.name) is None:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o600
                            or info.st_nlink != 1
                            or now - info.st_mtime < CANCELLATION_CURSOR_TEMP_STALE_SECONDS
                        ):
                            continue
                        os.unlink(entry.name, dir_fd=directory_descriptor)
                        removed += 1
                    except OSError:
                        continue
        except OSError:
            return
        finally:
            if directory_descriptor is not None:
                owned_descriptor = directory_descriptor
                directory_descriptor = None
                try:
                    os.close(owned_descriptor)
                except OSError:
                    pass

    def _warn_cancellation_cursor_failure(self, lane: str, error: OSError) -> None:
        """Expose degraded restart fairness without turning it into an outage."""
        now = self._monotonic()
        previous = self._cancellation_cursor_warning_at.get(lane)
        if previous is not None and now - previous < CANCELLATION_CURSOR_WARNING_INTERVAL:
            return
        self._cancellation_cursor_warning_at[lane] = now
        self.log(
            f"[cancel:{lane}] restart-fairness cursor persist failed "
            f"(errno={error.errno}); cancellation continues without durable rotation"
        )

    def _write_cancellation_cursor(self, lane: str, task_id: str) -> None:
        """Atomically persist one bounded hint before crossing the remote boundary."""
        target = self.cancellation_cursor_path(lane)
        temporary: Path | None = None
        descriptor: int | None = None
        try:
            directory = self._cancellation_cursor_directory(create=True)
            self._cleanup_cancellation_cursor_temps(directory, lane)
            target = directory / target.name
            temporary = target.with_name(
                f".{target.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
            )
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            content = f"{task_id}\n".encode("ascii")
            if os.write(descriptor, content) != len(content):
                raise OSError("short cancellation cursor write")
            os.fsync(descriptor)
            owned_descriptor = descriptor
            descriptor = None
            os.close(owned_descriptor)
            os.replace(temporary, target)
            directory_descriptor = os.open(
                target.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
            try:
                os.fsync(directory_descriptor)
            finally:
                owned_directory_descriptor = directory_descriptor
                directory_descriptor = None
                os.close(owned_directory_descriptor)
        except OSError as error:
            # Fairness metadata grants no authority. Persistent I/O failure can
            # lose restart rotation, so warn (throttled) while cancellation
            # itself continues from the ledger-projected candidate set.
            self._warn_cancellation_cursor_failure(lane, error)
        finally:
            if descriptor is not None:
                owned_descriptor = descriptor
                descriptor = None
                try:
                    os.close(owned_descriptor)
                except OSError:
                    pass
            if temporary is not None:
                try:
                    temporary.unlink()
                except OSError:
                    pass

    def _select_due_terminal_transfer(
        self, lane: str, parked: Sequence[TaskState]
    ) -> TaskState | None:
        """Choose one due park fairly; a backed-off head cannot starve its lane.

        Ordering is stable by first-park timestamp and task id.  The cursor
        advances before reconciliation, including on an error, so each due task
        gets one turn before the scan wraps.  Retry/backoff state is intentionally
        process-local: after a scheduler restart every parked task is immediately
        due once, then receives its own fresh bounded backoff.  No provider start
        is reachable through this selector.
        """
        ordered = sorted(parked, key=lambda state: (state.updated_at, state.task_id))
        if not ordered:
            return None
        with self._terminal_transfer_lock:
            now = self._monotonic()
            task_ids = [state.task_id for state in ordered]
            cursor = self._terminal_transfer_cursor.get(lane)
            start = (task_ids.index(cursor) + 1) % len(ordered) if cursor in task_ids else 0
            for offset in range(len(ordered)):
                state = ordered[(start + offset) % len(ordered)]
                retry = self._terminal_transfer_retries.get(state.task_id)
                if f"transfer-rescue:{state.attempt}" in state.idempotency_keys and not (retry or {}).get("rescued"):
                    retry = {"attempts": 0, "next_retry_monotonic": now, "rescued": True}
                    self._terminal_transfer_retries[state.task_id] = retry
                expired = (self.engine._clock() - parse_iso(state.updated_at)).total_seconds() >= 7200
                if retry is not None and now < retry["next_retry_monotonic"] and not expired:
                    continue
                self._terminal_transfer_cursor[lane] = state.task_id
                return state
            return None

    def _record_terminal_transfer_retry(self, task_id: str, status: str, *, cancellation: bool = False) -> None:
        with self._terminal_transfer_lock:
            retries = self._cancellation_retries if cancellation else self._terminal_transfer_retries
            if status != ("cancelling" if cancellation else "REMOTE_TERMINAL_TRANSFER_PENDING"):
                retries.pop(task_id, None)
                return
            previous = retries.get(task_id)
            attempts = int((previous or {}).get("attempts", 0)) + 1
            exponent = min(attempts - 1, 20)
            delay = min(
                self.terminal_transfer_retry_base * (2 ** exponent),
                self.terminal_transfer_retry_max,
            )
            if attempts >= 20:
                delay = 0  # Close on the next scheduler tick; no 21st remote call.
            now = self._monotonic()
            retries[task_id] = {
                "rescued": bool((previous or {}).get("rescued")),
                "attempts": attempts,
                "last_attempt_at": now_iso(),
                "next_retry_monotonic": now + delay,
                "retry_after_seconds": delay,
            }

    def _record_terminal_transfer_retry_from_durable(self, task_id: str) -> None:
        """Update process-local backoff from the authoritative task projection."""
        try:
            status = self.engine.task(task_id).status
        except Exception:  # noqa: BLE001 - selected task was pending; fail closed
            status = "REMOTE_TERMINAL_TRANSFER_PENDING"
        self._record_terminal_transfer_retry(task_id, status)

    def terminal_transfer_status(
        self, states: dict[str, TaskState] | None = None
    ) -> dict[str, Any]:
        """Durable park age/count plus this scheduler's bounded retry state."""
        diagnostic = self.engine.terminal_transfer_diagnostics(states=states)
        now = self._monotonic()
        pending_ids = {task["task_id"] for task in diagnostic["tasks"]}
        with self._terminal_transfer_lock:
            for task_id in set(self._terminal_transfer_retries) - pending_ids:
                self._terminal_transfer_retries.pop(task_id, None)
            pending_lanes = {task["lane"] for task in diagnostic["tasks"]}
            for lane, task_id in list(self._terminal_transfer_cursor.items()):
                if lane not in pending_lanes or task_id not in pending_ids:
                    self._terminal_transfer_cursor.pop(lane, None)
            retries = {
                task_id: dict(retry)
                for task_id, retry in self._terminal_transfer_retries.items()
            }
            cursors = dict(self._terminal_transfer_cursor)
        never_redriven = []
        for task in diagnostic["tasks"]:
            retry = retries.get(task["task_id"])
            attempts = int((retry or {}).get("attempts", 0))
            task["automatic_redrive"] = {
                "component": "scheduler-lane-worker",
                "attempts": attempts,
                "attempts_since_scheduler_start": attempts,
                "last_attempt_at": (retry or {}).get("last_attempt_at"),
                "next_retry_in_seconds": (
                    max(0, int(retry["next_retry_monotonic"] - now))
                    if retry is not None
                    else 0
                ),
                "retry_after_seconds": (retry or {}).get("retry_after_seconds", 0),
                "provider_start_allowed": False,
            }
            if attempts == 0:
                never_redriven.append(task["task_id"])
        diagnostic["automatic_redrive"] = {
            "enabled": True,
            "selection": "due-round-robin",
            "base_seconds": self.terminal_transfer_retry_base,
            "maximum_seconds": self.terminal_transfer_retry_max,
            "never_redriven": never_redriven,
            "never_redriven_since_scheduler_start": never_redriven,
            "restart_policy": "immediate-per-task-retry-with-fresh-backoff",
            "scheduler_started_at": self._started_at,
            "last_selected_by_lane": cursors,
        }
        if never_redriven:
            diagnostic["alert"] = True
            if "never-redriven" not in diagnostic["alert_reasons"]:
                diagnostic["alert_reasons"].append("never-redriven")
        return diagnostic

    def _pending_cleanup(self, lane, states):
        if not self.engine._codex_on_darwin(lane):
            return self.engine.terminal_cleanup_pending(lane, states=states)
        now = self._monotonic()
        if now >= self._next_pro_retention_scan:
            self._pro_expiry_candidates = {
                state.task_id for state in states.values()
                if self.engine._pro_expiry_outstanding(state)
            }
            self._next_pro_retention_scan = now + PRO_RETENTION_SCAN_INTERVAL
        return self.engine.terminal_cleanup_pending(
            lane, states=states, expiry_candidates=self._pro_expiry_candidates)

    def _start_pro_cleanup(self, lane: str, candidates: list[TaskState]) -> None:
        if self._stop.is_set() or self._background_has_kind(lane, "cleanup"):
            return
        selected = next((s for s in candidates if not self._background_has_task(lane, s.task_id)), None)
        if selected is not None:
            self._start_background(lane, "cleanup", selected.task_id,
                lambda report: report.outcomes.append(self.engine.reconcile_terminal_cleanup(
                    selected.task_id, self.executor_factory())))

    def _execute(self, task_id: str, lane: str, report: TickReport) -> None:
        try:
            started = self._monotonic()
            outcome = self.engine.execute(task_id, self.executor_factory())
            report.outcomes.append(outcome)
            if outcome.running_poll_succeeded and outcome.status == "running" and self.engine._codex_on_darwin(lane):
                with self._background_lock:
                    self._last_real_poll[lane][task_id] = started
        except ConflictError as error:
            # Another executor owns this run right now. Nothing to recover.
            report.errors.append({"stage": f"execute:{lane}", "detail": str(error)})
        except NotEnabledError as error:
            report.errors.append({"stage": f"execute:{lane}", "detail": str(error)})
        except AiLinkError as error:
            report.errors.append({"stage": f"execute:{lane}", "detail": str(error)})

    def _background_has_task(self, lane: str, task_id: str) -> bool:
        with self._background_lock:
            return any(key[1] == task_id for key in self._background[lane])

    def _background_has_kind(self, lane: str, kind: str) -> bool:
        with self._background_lock:
            return any(key[0] == kind for key in self._background[lane])

    def _background_task_ids(self, lane: str, kind: str) -> list[str]:
        with self._background_lock:
            return sorted(task_id for (active_kind, task_id) in self._background[lane]
                          if active_kind == kind)

    def _collect_background(self, lane: str, report: TickReport) -> None:
        with self._background_lock:
            finished = self._background_reports[lane]
            self._background_reports[lane] = []
        for result in finished:
            report.outcomes.extend(result.outcomes)
            report.errors.extend(result.errors)

    def _prune_background(self, lane: str) -> bool:
        """Join finished calls before their task ids become eligible again (lock held)."""
        pruned = False
        for key, worker in list(self._background[lane].items()):
            if key in self._background_done[lane] or not worker.is_alive():
                worker.join()
                self._background[lane].pop(key)
                self._background_done[lane].discard(key)
                pruned = True
        return pruned

    def _start_background(
        self, lane: str, kind: str, task_id: str, call: Callable[[TickReport], None],
        *, retry_state: TaskState | None = None,
    ) -> None:
        """Run one remote task call without occupying the lane admission loop."""
        with self._background_lock:
            if any(key[1] == task_id for key in self._background[lane]):
                return

            def run() -> None:
                started = self._monotonic()
                result = TickReport(started_at=now_iso())
                updated: TaskState | None = None
                try:
                    call(result)
                except Exception as error:  # noqa: BLE001 - keep lane owner alive
                    result.errors.append({
                        "stage": f"{kind}:{lane}",
                        "detail": f"{type(error).__name__}: {error}",
                    })
                finally:
                    try:
                        # A completed remote call can mutate the ledger while
                        # the lane is using its coalesced pre-call projection.
                        # Refresh before its id becomes selectable again.
                        updated = self._coalesced_snapshot(fresh=True).get(task_id)
                    except Exception as error:  # noqa: BLE001 - visibility failure must not strand a thread
                        result.errors.append({
                            "stage": f"snapshot:{lane}",
                            "detail": f"{type(error).__name__}: {error}",
                        })
                    try:
                        with self._background_lock:
                            self._background_reports[lane].append(result)
                        for outcome in result.outcomes:
                            self.log(f"{outcome.task_id}: {outcome.status} — {outcome.detail}")
                        for error in result.errors:
                            self.log(f"[{error['stage']}] {error['detail']}")
                    finally:
                        try:
                            start_retry = (kind == "execute" and retry_state is not None
                                           and self._unaccepted_start_retry(updated, retry_state))
                        except Exception as error:  # noqa: BLE001 - retry hint cannot strand the task worker
                            try:
                                self.log(f"[start-retry:{lane}] hint failed: {type(error).__name__}")
                            except Exception:  # noqa: BLE001 - diagnostics cannot strand the worker either
                                pass
                            start_retry = False
                        if start_retry:
                            # Keep this task reserved until the existing short
                            # interval elapses; unrelated admission continues.
                            # An unaccepted start is the costliest macOS call
                            # (lock, python, process census); ask at most every 15 s.
                            delay = (max(30, self.interval)
                                     if self.engine._cpu_capacity_wait(updated.provider_start_detail)
                                     else max(START_RETRY_SECONDS, self.interval))
                            self._stop.wait(delay)
                            try:
                                start_retry = self._unaccepted_start_retry(
                                    self.engine.task(task_id), retry_state
                                )
                            except Exception:  # noqa: BLE001 - stale visibility must not strand a worker
                                start_retry = False
                        if kind == "execute" and self.engine._remote_codex(lane):
                            self._pace_poll(task_id, updated, result, start_retry, started)
                        # Only durable progress warrants immediate admission.
                        # Transport errors remain visible in the report, but
                        # waking on one would retry a fast refusal in a loop.
                        wake = any(
                            outcome.status not in {
                                "running", "cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"
                            }
                            for outcome in result.outcomes
                        )
                        if kind == "preflight":
                            try:
                                state = self.engine.task(task_id)
                                receipt = state.target_preflight or {}
                                wake = receipt.get("attempt") == state.attempt + 1
                            except AiLinkError:
                                wake = False
                        if start_retry and not self._stop.is_set():
                            wake = True
                        # Publish completion before the wake. If the lane
                        # enters its next drain while this thread is still
                        # unwinding, it can join rather than wait idle again.
                        with self._background_lock:
                            self._background_done[lane].add((kind, task_id))
                        if wake:
                            self._lane_wake[lane].set()

            worker = threading.Thread(
                target=run, name=f"ai-link-{lane}-{kind}-{task_id}", daemon=False
            )
            self._background[lane][(kind, task_id)] = worker
            try:
                worker.start()
            except Exception:
                self._background[lane].pop((kind, task_id), None)
                raise

    def _unaccepted_start_retry(
        self, state: TaskState | None, previous: TaskState | None = None,
    ) -> bool:
        if (state is None or not self.engine._codex_on_darwin(state.lane)
                or state.status not in {"claimed", "running"}
                or state.prompt_accepted or state.provider_start_failures <= 0
                or state.lease is None or state.lease.get("lease_owner") != self.engine.executor_id):
            return False
        if previous is not None and (
            state.attempt != previous.attempt
            or previous.lease is None
            or state.lease.get("lease_id") != previous.lease.get("lease_id")
            or (state.provider_start_failures <= previous.provider_start_failures
                and not self.engine._cpu_capacity_wait(state.provider_start_detail))
        ):
            return False
        try:
            return parse_iso(state.lease["expires_at"], "lease.expires_at") > self.engine._clock()
        except (AiLinkError, KeyError, TypeError, ValueError):
            return False

    def _wait_background(self, lane: str) -> None:
        # Hold the lane flock until every remote call has really returned.
        while True:
            with self._background_lock:
                workers = list(self._background[lane].values())
            if not workers:
                return
            for worker in workers:
                worker.join()
            with self._background_lock:
                self._prune_background(lane)

    # ------------------------------------------------------------------
    # the long run
    # ------------------------------------------------------------------

    def request_stop(self, *_args: Any) -> None:
        """Finish the current task, then exit. Never abandon a running lease."""
        self._stop.set()
        for wake in self._lane_wake.values():
            wake.set()
        for wake in self._admission_wake.values():
            wake.set()

    def serve(self, max_ticks: int | None = None) -> int:
        """Independent lane and source-admission workers plus housekeeping."""
        # A scheduler that was stopped can be served again; the stop flag is
        # per-run, not a one-way latch on the object.
        self._stop.clear()
        previous = {}
        for signal_number in (signal.SIGTERM, signal.SIGINT):
            try:
                previous[signal_number] = signal.signal(signal_number, self.request_stop)
            except ValueError:  # pragma: no cover - not the main thread
                pass
        self.log(f"ai-link scheduler serving lanes: {', '.join(self.lanes)}")
        counted = {lane: 0 for lane in self.lanes}
        workers = [
            threading.Thread(
                target=self._lane_loop,
                args=(lane, max_ticks, counted),
                name=f"ai-link-{lane}",
                daemon=True,
            )
            for lane in self.lanes
        ]
        admission_hosts = (
            ADMISSION_SOURCE_HOSTS
            if isinstance(self.engine.control, BrokerBackend)
            else ()
        )
        admission_workers = [
            threading.Thread(
                target=self._agent_admission_loop,
                args=(source_host, max_ticks),
                name=f"ai-link-agent-admission-{source_host}",
                daemon=True,
            )
            for source_host in admission_hosts
        ]
        def start_housekeeper() -> threading.Thread:
            worker = threading.Thread(target=self._reap_loop, name="ai-link-reap", daemon=True)
            worker.start()
            return worker

        try:
            for worker in [*admission_workers, *workers]:
                worker.start()
            housekeeper = start_housekeeper()
            # Also supervise recovery on a coordinator with no enrolled lanes.
            while not self._stop.is_set():
                active = next((worker for worker in workers if worker.is_alive()), None)
                if active is not None:
                    active.join(timeout=1)
                elif workers or max_ticks is not None:
                    break
                elif self._stop.wait(1):
                    break
                if not self._stop.is_set() and not housekeeper.is_alive():
                    self.log("[reap] recovery thread exited, restarting")
                    housekeeper = start_housekeeper()
            for worker in workers:
                worker.join()
            self.request_stop()
            for worker in admission_workers:
                # The source-host flock still fences every attestation child.
                worker.join()
            housekeeper.join(timeout=self.interval + 5)
        finally:
            self.request_stop()
            for signal_number, handler in previous.items():
                signal.signal(signal_number, handler)
        self.log("ai-link scheduler stopped cleanly")
        self._publish()
        return sum(counted.values())

    def _agent_admission_loop(self, source_host: str, max_ticks: int | None) -> None:
        """Drain family intent independently of provider lanes.

        Agent admissions are not lane tasks yet. They therefore cannot rely on
        a lane worker to discover them, and a slow source checkout must not
        block either the other source host or provider polling.
        """
        label = f"_agent_admission:{source_host}"
        try:
            guard = single_instance(self.agent_admission_lock_path(source_host))
            guard.__enter__()
        except ConflictError as error:
            self.log(f"[{label}] not served: {error}")
            self._record(label, {"owned": False, "detail": str(error)})
            return
        ticks = 0
        last_publication = float("-inf")
        last_claim_failed = False
        active: dict[str, threading.Thread] = {}
        held_reclaims: dict[str, dict[str, Any]] = {}
        finished: list[tuple[str, str, ExecutionOutcome | None, str]] = []
        finished_lock = threading.Lock()
        wake = self._admission_wake[source_host]

        def start(admission: dict[str, Any]) -> None:
            task_id = str(admission["task_id"])
            started_at = now_iso()

            def attest() -> None:
                outcome: ExecutionOutcome | None = None
                error_detail = ""
                try:
                    outcome = self.engine.process_agent_admission(
                        source_host, self.executor_factory(), admission=admission
                    )
                except Exception as error:  # noqa: BLE001 - keep the host owner alive
                    error_detail = f"{type(error).__name__}: {error}"
                finally:
                    with finished_lock:
                        finished.append((task_id, started_at, outcome, error_detail))
                    wake.set()

            worker = threading.Thread(
                target=attest, name=f"ai-link-agent-admission-{source_host}-{task_id}",
                daemon=False,
            )
            active[task_id] = worker
            try:
                worker.start()
            except Exception:
                active.pop(task_id)
                self.engine.control.defer_agent_admission(
                    task_id, str(admission["claim_nonce"]),
                    "source scheduler could not start attestation", attempted=False,
                )
                raise

        def publish(started_at: str, outcome: ExecutionOutcome | None,
                    error_detail: str) -> None:
            nonlocal last_publication
            states = self._coalesced_snapshot(fresh=outcome is not None or bool(error_detail))
            last_publication = self._monotonic()
            if outcome is not None:
                state = states.get(outcome.task_id)
                if state is not None and state.lane in self._lane_wake:
                    self._lane_wake[state.lane].set()
            self._record(label, {
                "owned": True, "last_tick": started_at,
                "acted": int(outcome is not None),
                "errors": [error_detail] if error_detail else [],
                "detail": outcome.detail if outcome is not None else "",
            }, states=states)
            if outcome is not None:
                self.log(f"{outcome.task_id}: {outcome.status} — {outcome.detail}")
            if error_detail:
                self.log(f"[{label}] {error_detail}")

        def publish_safe(started_at: str, outcome: ExecutionOutcome | None,
                         error_detail: str) -> None:
            try:
                publish(started_at, outcome, error_detail)
            except Exception as error:  # noqa: BLE001 - telemetry cannot stop admission
                try:
                    self.log(f"[{label}] publish failed: {type(error).__name__}: {error}")
                except Exception:  # noqa: BLE001 - even the reporter can be unavailable
                    pass

        def defer_safe(admission: dict[str, Any], reason: str) -> None:
            try:
                self.engine.control.defer_agent_admission(
                    str(admission["task_id"]), str(admission["claim_nonce"]), reason,
                    attempted=False,
                )
            except Exception as error:  # noqa: BLE001 - stale nonce is recovered by authority TTL
                try:
                    self.log(f"[{label}] defer failed: {type(error).__name__}: {error}")
                except Exception:  # noqa: BLE001 - guard cleanup must continue
                    pass

        def collect(*, launch_reclaims: bool = True) -> None:
            with finished_lock:
                results = finished[:]
                finished.clear()
            for task_id, started_at, outcome, error_detail in results:
                active.pop(task_id).join()
                publish_safe(started_at, outcome, error_detail)
                if launch_reclaims and task_id in held_reclaims and not self._stop.is_set():
                    try:
                        start(held_reclaims.pop(task_id))
                    except Exception as error:  # noqa: BLE001 - one failed child cannot kill host owner
                        publish_safe(now_iso(), None, f"{type(error).__name__}: {error}")

        try:
            while not self._stop.is_set() and (max_ticks is None or ticks < max_ticks):
                wake.clear()
                if self._stop.is_set():
                    break
                collect()
                started_at = now_iso()
                try:
                    admission = self.engine.control.claim_agent_admission(source_host)
                    error_detail = ""
                except Exception as error:  # noqa: BLE001 - bounded retry on control failure
                    admission = None
                    error_detail = f"{type(error).__name__}: {error}"
                ticks += 1
                if admission is not None:
                    if self._stop.is_set():
                        defer_safe(admission, "source scheduler stopped before attestation")
                        break
                    task_id = str(admission["task_id"])
                    if task_id in active:
                        # A stale 300-second nonce can be reclaimed while its
                        # old call unwinds. Never overlap two calls for it.
                        held_reclaims[task_id] = admission
                    else:
                        try:
                            start(admission)
                        except Exception as error:  # noqa: BLE001 - bounded retry after thread failure
                            publish_safe(started_at, None, f"{type(error).__name__}: {error}")
                            wake.wait(self.interval)
                    continue  # claim another pending intent without the 5s idle gap
                if (error_detail or self._monotonic() - last_publication >= self.idle_interval
                        or (max_ticks is not None and ticks >= max_ticks)):
                    publish_safe(started_at, None, error_detail)
                # Only healthy empty claims get the short poll. Keep one normal
                # interval after recovery too, so intermittent errors do not
                # immediately accelerate requests against a struggling broker.
                delay = self.interval if error_detail or last_claim_failed else min(self.interval, 1.0)
                last_claim_failed = bool(error_detail)
                wake.wait(delay)
        finally:
            try:
                for worker in active.values():
                    worker.join()
                collect(launch_reclaims=False)
                for admission in held_reclaims.values():
                    defer_safe(admission, "source scheduler stopped before reclaimed attestation")
            finally:
                guard.__exit__()

    def _poll_due(self, state: TaskState, result_waits: dict[str, float | None] | None = None,
                  *, pace: bool = True, node_reports: NodeReportTick | None = None) -> bool:
        """A quiet remote run waits its turn; an ended turn is polled at once."""
        skipped = self._report_poll_after.get(state.lane, {}) if pace and node_reports is not None else {}
        if not getattr(state, "prompt_accepted", False) or state.status != "running":
            skipped.pop(state.task_id, None)
            self._next_poll.pop(state.task_id, None)
            self._result_waits.discard(state.task_id)
            return True
        # Paced from the poll's start; the slack lets the lane tick that lands
        # just before the deadline take it rather than one interval later.
        now = self._monotonic()
        try:
            pending = self._completed_turn_pending(state)
            # A short configured idle interval must not age out the report
            # while this delivery is still in its grace period.
            if not pending and self.idle_interval < RESULT_WAIT_SECONDS:
                pending = (self._completed_turn_pending(state, max_age=DEFAULT_IDLE_INTERVAL)
                           and self.engine._pushed_result_in_share(state))
            if pending:
                skipped.pop(state.task_id, None)
                if result_waits is None:
                    result_waits = {}
                if state.task_id not in result_waits:
                    remaining = RESULT_WAIT_SECONDS - (self.engine._clock() - reported_end(state)).total_seconds()
                    waiting = (remaining > 0 and self.engine._pushed_result_in_share(state)
                               and self.engine.pushed_results.should_wait(state.task_id))
                    result_waits[state.task_id] = now + remaining if waiting else None
                deadline = result_waits[state.task_id]
                if deadline is not None and now < deadline:
                    self._result_waits.add(state.task_id)
                    return False
                self._result_waits.discard(state.task_id)
                return True
        except Exception:  # noqa: BLE001 - a hint failure must not stall polling
            skipped.pop(state.task_id, None)
            return True
        if state.task_id in self._result_waits:
            # The tick came after the report had aged out: the wait is over all the same.
            self._result_waits.discard(state.task_id)
            skipped.pop(state.task_id, None)
            return True
        if not pace:
            return True
        report_deadline = skipped.get(state.task_id)
        # Once a report replaces a poll, validate the hint every tick even
        # while waiting for the next 30-second renewal opportunity.
        if report_deadline is None and now + 2.0 < self._next_poll.get(state.task_id, 0.0):
            return False
        if node_reports is not None and node_reports.includes(state.task_id):
            reason, bound = self._report_poll_reason(state, node_reports, now)
            if reason is None and bound is not None:
                if report_deadline is not None and now < report_deadline:
                    return False
                try:
                    self.engine.execution_route(state)  # Raises when the bound node or route was fenced.
                except Exception:  # noqa: BLE001 - the normal poll reports the refusal
                    reason = "bound"
                try:
                    if (reason is None and self.engine._lease_needs_renewal(state) and not self.engine.renew_lease(
                        state.task_id, expected_lease_id=state.lease["lease_id"],
                    )):
                        reason = "lease"
                except Exception:  # noqa: BLE001 - the normal poll handles renewal failures
                    reason = "lease"
                if reason is None:
                    skipped[state.task_id] = min(now + REPORT_POLL_SECONDS, bound)
                    with self._status_lock:
                        self._report_poll_counts["skipped"] += 1
                    return False
            if reason is not None:
                node_reports.real_reasons[state.task_id] = reason
        skipped.pop(state.task_id, None)
        return True

    def _report_poll_reason(self, state: TaskState, reports: NodeReportTick,
                            now: float) -> tuple[str | None, float | None]:
        try:
            if (state.cancellation or state.unfinished_transfers or reported_end(state) is not None
                    or not self.engine._eligible_for_pushed_result(state)):
                return "bound", None
            wall = self.engine._clock()
            lease = state.lease
            if (not lease or not lease.get("lease_id") or lease.get("lease_owner") != self.engine.executor_id
                    or parse_iso(lease["expires_at"], "lease.expires_at") <= wall):
                return "lease", None
            # A forced real poll paces the next one too: both gaps must fit in what is left of the lease.
            if self.engine.lease_seconds < 2 * REAL_POLL_MAX_AGE:
                return "lease", None
            # The result already lies here: whatever the report says, take it now.
            if self.engine._pushed_result_in_share(state) and not self.engine.pushed_results.should_wait(state.task_id):
                return "bound", None
            last = self._last_real_poll[state.lane].get(state.task_id)
            if last is None or not 0 <= now - last < REAL_POLL_MAX_AGE:
                return "bound", None
            principal = "@".join(state.active_provider_identity())
            return reports.reason(principal, state.task_id, state.attempt, wall.timestamp()), last + REAL_POLL_MAX_AGE
        except Exception:  # noqa: BLE001 - an invalid report hint means an ordinary poll
            return "unreadable", None

    def _pace_poll(self, task_id: str, updated: TaskState | None,
                   result: TickReport, start_retry: bool, started: float | None = None) -> None:
        """After a poll that found the provider still working, wait before the next.

        A poll that failed outright (no outcome, only an error) is paced too:
        an overloaded macOS node must not be asked again every lane tick.
        """
        try:
            quiet = (updated is not None and updated.status == "running"
                     and getattr(updated, "prompt_accepted", False) and not start_retry
                     and (bool(result.outcomes) or bool(result.errors))
                     and all(outcome.status == "running" for outcome in result.outcomes)
                     and not self._completed_turn_pending(updated))
        except Exception:  # noqa: BLE001 - pacing is an optimisation, never a blocker
            quiet = False
        if quiet:
            live = getattr(updated, "live", None)
            ended = (isinstance(live, dict) and live.get("attempt") == getattr(updated, "attempt", None)
                     and live.get("phase") in {"completed", "failed", "interrupted"})
            self._next_poll[task_id] = ((self._monotonic() if started is None else started)
                                        + (ENDED_POLL_SECONDS if ended else RUNNING_POLL_SECONDS))
        else:
            self._next_poll.pop(task_id, None)

    def _completed_turn_pending(self, state: TaskState, *, max_age: float | None = None) -> bool:
        """A current owned turn ended; its terminal manifest may still be saving."""
        if (not self.engine._codex_on_darwin(state.lane) or state.status != "running"
                or not getattr(state, "prompt_accepted", False)):
            return False
        live = state.live or {}
        lease = state.lease or {}
        if not isinstance(live, dict) or not isinstance(lease, dict):
            return False
        if (live.get("attempt") != state.attempt
                or live.get("phase") not in {"completed", "failed", "interrupted"}
                or lease.get("lease_owner") != self.engine.executor_id):
            return False
        try:
            now = self.engine._clock()
            age = (now - reported_end(state)).total_seconds()
            freshness = min(self.idle_interval, DEFAULT_IDLE_INTERVAL) if max_age is None else max_age
            return (0 <= age <= freshness
                    and parse_iso(lease["expires_at"], "lease.expires_at") > now)
        except (AiLinkError, KeyError, TypeError, ValueError):
            return False

    def _wait_for_lane(self, lane: str, delay: float,
                       states: dict[str, TaskState] | None) -> None:
        wake = self._lane_wake[lane]
        if states is not None and any(
            state.lane == lane and state.mode == "dot"
            and (state.status in {"claimed", "running"} or state.dot_lookup_seq)
            for state in states.values()
        ):
            delay = min(delay, 2)
        if not self.engine._codex_on_darwin(lane) or delay <= 1 or states is None:
            wake.wait(delay)
            return

        # Agent admission wakes us in-process; owner submissions arrive through
        # another process. Inspect only the cached/incremental control snapshot
        # while idle without contacting the macOS node. Pending work must not
        # accelerate remote retries, running polls or cleanup. Actual claim
        # still revalidates CAS.
        # The end of a host transport cooldown is a wake-up too: work parked
        # behind it must not wait out the rest of the idle interval.
        try:
            cooling = LiveExecutor.transport_cooldowns().get(
                self.engine.topology.lane(lane).host, {}
            ).get("retry_after_seconds")
        except Exception:  # noqa: BLE001 - diagnostics cannot stop the wait
            cooling = None
        if isinstance(cooling, (int, float)) and cooling > 0:
            delay = min(delay, cooling + 0.1)
        deadline = self._monotonic() + delay
        try:
            before = {state.task_id: state.run_authorization is not None
                      for state in states.values() if state.lane == lane}
            waiting_for_slot = any(s.lane == lane and s.status in {"prepared", "queued"}
                                   for s in states.values())
            busy_before = len(self._pro_occupied(lane, states)) if waiting_for_slot else 0
            ended = {s.task_id for s in states.values() if self._completed_turn_pending(s)}
            lookups = {s.dot_lookup_seq for s in states.values() if s.lane == lane and s.dot_lookup_seq}
            while not self._stop.is_set():
                remaining = deadline - self._monotonic()
                if remaining <= 0 or wake.wait(min(1.0, remaining)):
                    return
                current = self._coalesced_snapshot()
                if any(s.lane == lane and s.dot_lookup_seq and s.dot_lookup_seq not in lookups
                       for s in current.values()):
                    return
                if busy_before and len(self._pro_occupied(lane, current)) < busy_before:
                    return
                if any(self._completed_turn_pending(s) and s.task_id not in ended
                       for s in current.values()):
                    return
                if any(state.lane == lane and state.status in {"prepared", "queued"}
                       and (state.task_id not in before or
                            (state.run_authorization is not None and not before[state.task_id]))
                       for state in current.values()):
                    return
        except Exception:  # The normal drain reports errors after the original backoff.
            wake.wait(max(0.0, deadline - self._monotonic()))

    def _lane_loop(self, lane: str, max_ticks: int | None, counted: dict[str, int]) -> None:
        try:
            guard = single_instance(self.lane_lock_path(lane))
            guard.__enter__()
        except ConflictError as error:
            # Another scheduler owns this lane. That is a configuration answer,
            # not an error to retry into: this worker simply does not run it.
            self.log(f"[{lane}] not served: {error}")
            self._record(lane, {"owned": False, "detail": str(error)})
            return
        try:
            while not self._stop.is_set():
                self._lane_wake[lane].clear()
                report = TickReport(started_at=now_iso())
                states: dict[str, TaskState] | None = None
                try:
                    states = self._drain_lane(lane, report, background=self.engine._codex_on_darwin(lane))
                except Exception as error:  # noqa: BLE001 - a lane bug must not kill the worker
                    report.errors.append(
                        {
                            "stage": f"drain:{lane}",
                            "detail": f"{type(error).__name__}: {error}",
                        }
                    )
                for outcome in report.outcomes:
                    self.log(f"{outcome.task_id}: {outcome.status} — {outcome.detail}")
                for error in report.errors:
                    self.log(f"[{error['stage']}] {error['detail']}")
                self._collect_background(lane, report)
                counted[lane] += 1
                self._record(
                    lane,
                    {
                        "owned": True,
                        "last_tick": report.started_at,
                        "acted": len(report.outcomes) - len(report.pending),
                        "polling": sorted({
                            *(outcome.task_id for outcome in report.pending),
                            *self._background_task_ids(lane, "execute"),
                        }),
                        "errors": [error["detail"] for error in report.errors][:3],
                        "detail": report.outcomes[-1].detail if report.outcomes else "",
                        "admission_wait": self._admission_wait.get(lane),
                    },
                    states=states,
                )
                if max_ticks is not None and counted[lane] >= max_ticks:
                    break
                if not self._stop.is_set():
                    try:
                        retrying_start = (self.engine._codex_on_darwin(lane) and any(
                            self._unaccepted_start_retry(state) or self._completed_turn_pending(state)
                            for state in self._coalesced_snapshot().values()
                        ))
                    except Exception:  # noqa: BLE001 - diagnostics cannot kill lane ownership
                        retrying_start = False
                    delay = (0 if self.engine._codex_on_darwin(lane) and report.launched else
                             self.interval if report.busy or retrying_start else self.idle_interval)
                    deadlines = [deadline for deadline in report.result_waits.values() if deadline is not None]
                    if report.report_poll_deadline is not None:
                        deadlines.append(report.report_poll_deadline)
                    if deadlines:
                        delay = min(delay, max(0, min(deadlines) - self._monotonic()))
                    self._wait_for_lane(lane, delay, states)
        finally:
            try:
                self._wait_background(lane)
                # Do not replay completed calls into a later serve() run.
                self._collect_background(lane, TickReport(started_at=now_iso()))
                # No in-flight poll remains. Release only our leases while
                # still holding the lane lock; remote provider jobs live on.
                self.engine.release_scheduler_leases(lane)
            finally:
                guard.__exit__()

    def _reap_loop(self) -> None:
        """Recover leases and apply daily retention for the local file backend."""
        next_compaction = self._monotonic() + PRO_RETENTION_SCAN_INTERVAL
        with self._status_lock:
            last_success = self._status.get("_reap", {}).get("last_success_at")
        while not self._stop.is_set():
            try:
                recovered = self.engine.reap()
                if recovered:
                    self.log(f"recovered {len(recovered)} expired lease(s)")
                states = self._coalesced_snapshot(fresh=bool(recovered))
                at = now_iso()
                self._record(
                    "_reap",
                    {"recovered": len(recovered), "at": at, "last_success_at": at},
                    states=states,
                )
                last_success = at
            except Exception as error:
                self.log(f"[reap] {type(error).__name__}: {error}")
                self._record("_reap", {
                    "detail": str(error), "at": now_iso(), "last_success_at": last_success,
                })
            if self._monotonic() >= next_compaction:
                next_compaction = self._monotonic() + PRO_RETENTION_SCAN_INTERVAL
                try:
                    if isinstance(self.engine.ledger, Ledger) and retention_enabled():
                        self.engine.ledger.compact(execute=True, scheduled=True)
                except Exception as error:
                    self.log(f"[compaction] {type(error).__name__}: {error}")
            self._stop.wait(self.reap_interval)

    # ------------------------------------------------------------------
    # visibility
    # ------------------------------------------------------------------

    def lane_lock_path(self, lane: str) -> Path:
        return self.engine.store.root / f"scheduler.{lane}.lock"

    def agent_admission_lock_path(self, source_host: str) -> Path:
        return self.engine.store.root / f"scheduler.agent-admission.{source_host}.lock"

    @property
    def status_path(self) -> Path:
        return self.engine.store.root / STATUS_FILE

    def _record(
        self,
        lane: str,
        entry: dict[str, Any],
        *,
        states: dict[str, TaskState] | None = None,
    ) -> None:
        with self._status_lock:
            self._status[lane] = entry
        self._publish(states=states)

    def _publish(self, *, states: dict[str, TaskState] | None = None) -> None:
        """Write what each lane is doing. A report, never an input.

        Nothing reads this back to decide anything — the ledger is the only
        state. It exists so `ai-link runner status` and a human can see that a
        lane is alive, or that one is quietly not being served at all.
        """
        try:
            diagnostic_states = (
                states if states is not None else self._coalesced_snapshot()
            )
            with self._terminal_transfer_lock:
                for task_id in list(self._cancellation_retries):
                    if task_id not in diagnostic_states or diagnostic_states[task_id].status != "cancelling":
                        self._cancellation_retries.pop(task_id, None)
            transfer_status = self.terminal_transfer_status(
                states=diagnostic_states
            )
        except Exception as error:  # noqa: BLE001 - visibility cannot stop work
            transfer_status = {
                "schema_version": 1,
                "available": False,
                # Keep the report-file fallback fail-closed even for consumers
                # that have not yet migrated to the ledger-derived CLI gate.
                "admission_safe": False,
                "pending_count": None,
                "oldest_age_seconds": None,
                "tasks": [],
                "alert": True,
                "alert_reasons": ["diagnostic-unavailable"],
                "detail": type(error).__name__,
            }
        with self._status_lock:
            payload = {
                "pid": os.getpid(),
                "updated_at": now_iso(),
                "lanes_served": list(self.lanes),
                "stopping": self._stop.is_set(),
                "lanes": dict(self._status),
                "terminal_transfer": transfer_status,
                "pushed_results": self.engine.pushed_results.status(),
                "node_reports": {
                    "skipped": self._report_poll_counts["skipped"],
                    "real_in_share": self._report_poll_counts["real"],
                    "reasons": {reason: self._report_poll_counts[reason]
                                for reason in ("stale", "absent", "bound", "lease", "unreadable")},
                },
                "transport_cooldowns": LiveExecutor.transport_cooldowns(),
            }
            publish_transport = self._monotonic() - self._last_transport_publish >= 5
            if publish_transport:
                self._last_transport_publish = self._monotonic()
            # Serialize this process's publishers and use an exclusive temp
            # name so another runner process cannot splice the same file.
            target = self.status_path
            temporary = None
            try:
                descriptor, name = tempfile.mkstemp(
                    prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
                )
                temporary = Path(name)
                try:
                    remaining = memoryview(json.dumps(payload, indent=2).encode("utf-8"))
                    while remaining:
                        written = os.write(descriptor, remaining)
                        if written == 0:
                            raise OSError(errno.EIO, "short status write")
                        remaining = remaining[written:]
                finally:
                    os.close(descriptor)
                os.replace(temporary, target)
            except (OSError, TypeError, ValueError):  # A report must never break a run.
                pass
            finally:
                if temporary is not None:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass
        if publish_transport and isinstance(self.engine.control, BrokerBackend):
            try:
                self.engine.control.ping(transport_cooldowns=payload["transport_cooldowns"])
            except Exception:  # Diagnostics must not interrupt task execution.
                pass


def read_status(state_dir: Path) -> dict[str, Any] | None:
    """What the running scheduler last reported, or None if none has."""
    target = Path(state_dir) / STATUS_FILE
    if target.is_symlink() or not target.exists():
        return None
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # pragma: no cover - a truncated report
        return None


def reported_transport_cooldowns(state_dir: Path) -> dict[str, Any]:
    """Fresh diagnostic only; never used to authorize or schedule a task."""
    report = read_status(state_dir)
    try:
        age = time.time() - parse_iso(report["updated_at"], "updated_at").timestamp()
        return report.get("transport_cooldowns", {}) if 0 <= age <= RUNNER_STATUS_FRESH_SECONDS else {}
    except (AiLinkError, TypeError, KeyError, ValueError):
        return {}


class single_instance:  # noqa: N801 - used as a context manager
    """One holder per lane.

    A second scheduler on the same lane would claim the same tasks. The lock is
    an advisory `flock`, so a killed scheduler releases it immediately and a
    restart just works — which is what makes `systemctl restart` uneventful.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.descriptor: int | None = None

    def __enter__(self) -> "single_instance":
        self.descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.fchmod(self.descriptor, 0o600)
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(self.descriptor)
            self.descriptor = None
            raise ConflictError(
                f"another ai-link scheduler already holds {self.path}"
            ) from error
        os.ftruncate(self.descriptor, 0)
        os.write(self.descriptor, f"pid={os.getpid()} since={now_iso()}\n".encode())
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.descriptor is None:  # pragma: no cover - defensive
            return
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_UN)
        finally:
            os.close(self.descriptor)
            self.descriptor = None
