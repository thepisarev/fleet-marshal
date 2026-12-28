"""Compare authenticated node observations with the ledger, outside its journal."""

from __future__ import annotations

import json
import statistics
import threading
import time
from pathlib import Path

from .agent_protocol import MAX_SHADOW_BYTES
from .authority import _atomic_write
from .errors import AiLinkError, ForbiddenError
from .events import MAX_ATTEMPTS_LIMIT
from .lanes import lane_target
from .node_books import DAY, PHASES, ROW_FIELDS, digest_field
from .node_reports import DIRECTORY as NODE_REPORTS, NodeReportPublisher
from .util import NAME_RE, TASK_ID_RE, UUID4_RE, canonical_json, parse_iso, secure_dir

RUNNING = frozenset({"accepted", "running", "ended", "sealed"})
#: Bounds of one node's file and of the reads under the lock that all requests share.
KEPT, MEASURE_PER_REPORT = 2000, 50
ENDED = frozenset({"ended", "sealed", "cleaned", "removed"})
AGREE = {"claimed": RUNNING | {None, "starting"}, "running": RUNNING, "terminal": ENDED}


def validate_report(report):
    if not isinstance(report, dict) or set(report) != {"instance", "counter", "complete", "attempts"}:
        raise AiLinkError("shadow report fields are invalid")
    instance, counter, complete, attempts = (report[k] for k in ("instance", "counter", "complete", "attempts"))
    if (not isinstance(instance, str) or not UUID4_RE.fullmatch(instance)
            or type(counter) is not int or not 1 <= counter <= 2**63 - 1
            or type(complete) is not bool or not isinstance(attempts, list)):
        raise AiLinkError("shadow report header is invalid")
    if len(canonical_json(report)) > MAX_SHADOW_BYTES:
        raise AiLinkError("shadow report exceeds 2 MiB")
    previous = ("", 0)
    for row in attempts:
        if not isinstance(row, dict) or set(row) != set(ROW_FIELDS):
            raise AiLinkError("shadow attempt fields are invalid")
        task, attempt, packet, phase, result, first, change = (row[k] for k in ROW_FIELDS)
        if (not isinstance(task, str) or not TASK_ID_RE.fullmatch(task)
                or type(attempt) is not int or not 1 <= attempt <= MAX_ATTEMPTS_LIMIT
                or not isinstance(phase, str) or phase not in PHASES
                or (packet is not None and digest_field(packet) is None)
                or (result is not None and digest_field(result) is None)
                or (phase == "sealed" and result is None)
                or type(first) is not int or type(change) is not int
                or not 0 <= first <= change <= 253402300799):
            raise AiLinkError("shadow attempt values are invalid")
        key = (task, attempt)
        if key <= previous:
            raise AiLinkError("shadow attempts must be sorted and unique")
        previous = key


def _active(state):
    return state.status in {"claimed", "running"} and state.attempt > 0


def _ledger_attempt(state, attempt, principal, recorded_times):
    if state is None:
        return None
    results = [entry for entry in state.results.values()
               if entry["attempt"] == attempt and _result_principal(state, entry) == principal]
    seq = min((state.result_seq[entry["result_id"]] for entry in results), default=None)
    recorded = recorded_times.get(seq)
    same = state.attempt == attempt and "@".join(state.active_provider_identity()) == principal
    if results or (same and state.is_terminal):
        terminal_at = recorded
        if terminal_at is None and same and state.is_terminal:
            stamp = ((state.result or {}).get("completed_at") or (state.failure or {}).get("failed_at")
                     or (state.cancellation or {}).get("cancelled_at") or state.updated_at)
            terminal_at = parse_iso(stamp).timestamp()
        return "terminal", terminal_at, recorded
    if same and _active(state):
        claimed = state.status == "claimed" and not state.prompt_acceptance
        return ("claimed" if claimed else "running"), None, None
    return None


def _result_principal(state, result):
    if result["lane"] == state.lane:
        return "@".join(state.active_provider_identity())
    provider = lane_target(result["lane"])
    return "@".join(provider) if provider else None


def disagreement(ledger, row, now):
    phase = row["phase"] if row is not None else None
    if phase == "conflict":
        return "conflict"
    if phase == "lost":
        return "lost"
    if ledger is None:
        return "unassigned:" + phase if phase else None
    status, terminal_at, _ = ledger
    if phase in AGREE[status] or (status == "terminal" and phase is None
                                and terminal_at is not None and now - terminal_at > DAY):
        return None
    return f"{status}:{phase or 'absent'}"


def _key(row):
    return row["task"], row["attempt"]


def _label(key):
    return f"{key[0]}:{key[1]}"


class ShadowReports:
    def __init__(self, directory, store, logger, *, clock=time.time):
        self.directory = Path(directory)
        self.store = store
        self.logger = logger
        self.publisher = NodeReportPublisher(self.directory.parent / NODE_REPORTS, logger)
        self.clock = clock
        self.lock = threading.Lock()
        self.active_since = None
        self.active = {}

    def _ledger(self, principal, keys, unmeasured, now):
        # Use the already coalesced control projection. Exact lookups inspect
        # only reported/known tasks between the once-a-minute active census.
        with self.store.lock:
            states = self.store._projection_unlocked()
            if self.active_since is None or now - self.active_since >= 60:
                self.active = {}
                for state in states.values():
                    if _active(state):
                        node = "@".join(state.active_provider_identity())
                        self.active.setdefault(node, set()).add((state.task_id, state.attempt))
                self.active_since = now
            keys = keys | self.active.get(principal, set())
            selected = {task: states.get(task) for task, _ in keys}
            # Result records have authoritative receipt times, unlike the
            # endpoint-provided timestamps in result payloads.
            # Only attempts still waiting for their measurement, and few per report.
            sequences = {seq for task in unmeasured[:MEASURE_PER_REPORT]
                         if (state := selected.get(task)) is not None for seq in state.result_seq.values()}
            recorded = {}
            seqs = list(sequences)
            for start in range(0, len(seqs), 500):
                group = seqs[start:start + 500]
                query = "SELECT seq, recorded_at FROM events WHERE event='run_result_recorded' AND seq IN ("
                for seq, stamp in self.store.connection.execute(
                    query + ",".join("?" for _ in group) + ")", group
                ):
                    recorded[seq] = parse_iso(stamp).timestamp()
        return {key: _ledger_attempt(selected[key[0]], key[1], principal, recorded) for key in keys}

    def receive(self, principal, report):
        identity = principal.split("@") if isinstance(principal, str) else []
        if len(identity) != 2 or not all(NAME_RE.fullmatch(part) for part in identity):
            raise ForbiddenError("shadow transport principal is invalid")
        validate_report(report)
        path = self.directory / (principal + ".json")
        with self.lock:
            secure_dir(self.directory)
            try:
                with path.open("rb") as stream:
                    saved = json.load(stream)
            except FileNotFoundError:
                saved = {}
            new_instance = saved.get("instance") != report["instance"]
            retired = saved.get("retired_instances", [])
            if ((not new_instance and report["counter"] <= saved["counter"])
                    or report["instance"] in retired):
                return {"ok": True, "ignored": True}
            if new_instance and "instance" in saved:
                retired = (retired + [saved["instance"]])[-32:]
            now = self.clock()
            observed = {_key(row): row for row in report["attempts"]}
            observations = saved.get("observations", {})
            # Measured is only an end these reports watched. Work that had ended before says nothing.
            moving = {_key(row) for row in saved.get("last_report", {}).get("attempts", []) if row["phase"] not in ENDED}
            for key in moving:
                if key in observed and observed[key]["phase"] in ENDED:
                    observations.setdefault(_label(key), {"first_end": now})
            unmeasured = [label.rpartition(":")[0] for label, item in sorted(
                observations.items(), key=lambda pair: -pair[1]["first_end"]) if "gain" not in item]
            pending = saved.get("pending", {})
            keys = set(observed) | {tuple(key) for key in saved.get("known", [])}
            keys |= {(task, int(attempt)) for task, _, attempt in (label.rpartition(":") for label in pending)}
            ledger = self._ledger(principal, keys, unmeasured, now)
            confirmed = saved.get("disagreements", [])
            gains = saved.get("gains", [])
            known, current, next_observations, new_confirmed = [], {}, {}, []
            for key, fact in sorted(ledger.items()):
                label = _label(key)
                row = observed.get(key)
                measurement = observations.get(label)
                if (measurement is not None and fact and fact[2] is not None
                        and "gain" not in measurement):
                    measurement["gain"] = fact[2] - measurement["first_end"]
                    gains.append(measurement["gain"])
                # What the ledger does not know is judged from each report alone and never kept.
                retained = bool(fact) and (row is not None or fact[0] != "terminal" or fact[1] is None
                                          or now - fact[1] <= DAY)
                if retained:
                    known.append(key)
                if measurement is not None and (retained or now - measurement["first_end"] <= DAY):
                    next_observations[label] = measurement
                    if not retained:
                        known.append(key)

                prior = pending.get(label)
                if row is None and not report["complete"]:
                    if prior and prior.get("confirmed_at") is not None:
                        current[label] = prior
                        if key not in known:
                            known.append(key)
                    continue
                reason = disagreement(fact, row, now)
                same = prior and prior["reason"] == reason
                if prior and not same and prior.get("confirmed_at") is not None:
                    for item in reversed(confirmed):
                        if _key(item) == key and item["closed_at"] is None:
                            item["closed_at"] = now
                            break
                if reason is None:
                    continue
                if not same or (new_instance and prior.get("confirmed_at") is None):
                    prior = {"reason": reason, "first_seen": now}
                if prior.get("confirmed_at") is None and now - prior["first_seen"] >= 90:
                    prior["confirmed_at"] = now
                    item = {"task": key[0], "attempt": key[1], **prior, "closed_at": None}
                    confirmed.append(item)
                    new_confirmed.append(item)
                current[label] = prior

            gains = gains[-500:]
            known = known[-KEPT:]
            next_observations = dict(sorted(next_observations.items(), key=lambda item: item[1]["first_end"])[-KEPT:])
            output = {
                "received_at": now, "instance": report["instance"], "counter": report["counter"],
                "last_report": report, "retired_instances": retired,
                "known": known, "pending": current, "observations": next_observations,
                "counters": {"attempts": len(observed), "disagreeing": len(current),
                             "confirmed_open": sum("confirmed_at" in item for item in current.values())},
                "disagreements": confirmed[-200:], "gains": gains,
                "gain": {"count": len(gains), "median": statistics.median(gains) if gains else None,
                         "largest": max(gains) if gains else None},
            }
            _atomic_write(path, canonical_json(output) + b"\n", mode=0o600)
            self.publisher.publish(principal, now, (
                f"{task}.{attempt}" for (task, attempt), row in observed.items()
                if row["phase"] == "running" and _label((task, attempt)) not in current
            ))
            for item in new_confirmed:
                self.logger.warning("shadow attempts disagreement: principal=%s task=%s attempt=%s reason=%s",
                                    principal, item["task"], item["attempt"], item["reason"])
        return {"ok": True, "ignored": False}
