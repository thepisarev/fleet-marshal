"""Durable queue: lanes, claiming, gates, lease recovery, retries, dedupe."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import time
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.base_import import BasePackReceipt, spool_path
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import AiLinkError, ConflictError, UnavailableError, UsageError
from fleet_marshal.gates import CoordinatorHostGate, FakeGate, LaneCapacityGate
from fleet_marshal.kz_capability import delegated_base_transfer_allowed, expected_operands
from fleet_marshal.lanes import REFUSED_LANES, lane_for, resolve_lane
from fleet_marshal.state import apply_event, project
from fleet_marshal.util import canonical_json, hash_object

from .harness import BASE_SHA, TempCase


# Historical endpoint text consumed by the capacity classifier and ledger replay.
CPU_CAPACITY_DETAIL = "Pro CPU busy: load1=31.20, threshold=16; waiting"


def mac_preflight_receipt(engine, state, *, base_present: bool) -> bytes:
    packet = state.packet
    attempt = state.attempt + 1
    checks = {
        "base_present": base_present,
        "branch_available": True,
        "worktree_available": True,
        "resources": True,
        "codex": True,
        "restore_helper": True,
        "repo_identity": True,
    }
    return canonical_json(
        {
            "protocol_version": 1,
            "task_id": state.task_id,
            "attempt": attempt,
            "packet_sha256": state.packet_sha256,
            "base_sha": packet["base_sha"],
            "mode": packet["mode"],
            "scope_sha256": hash_object(list(packet["scope"])),
            "repo_identity": packet["repo_identity"],
            "expected_repo_identity": packet["repo_identity"],
            "project": engine.remote_project(state),
            "branch": f"ai-link/{state.task_id.removeprefix('task-')}/attempt-{attempt}",
            "worktree": f"/tmp/worktrees/{state.task_id.removeprefix('task-')}/attempt-{attempt}",
            "host": CODEX_MAC,
            "checked_at": engine._clock().astimezone(dt.timezone.utc).isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z"),
            "endpoint_sha256": "e" * 64,
            "features": {"exact_base_import": 1},
            "ok": base_present,
            "checks": checks,
            "facts": {},
        }
    )


class LaneTests(TempCase):
    def test_a_target_maps_to_its_lane(self):
        for agent, host in (("claude", COORDINATOR), ("codex", CODEX_MAC)):
            with self.subTest(agent=agent, host=host):
                expected = next(
                    lane["name"] for lane in PROFILE.lanes
                    if lane["agent"] == agent and lane["host"] == host
                )
                self.assertEqual(lane_for(agent, host), expected)
        self.assertEqual(lane_for("worker", "node-a"), "node-a-heavy")

    def test_profile_refused_lanes_cannot_be_selected_explicitly(self):
        self.assertEqual(REFUSED_LANES, PROFILE.refused_lanes)
        refused = {**PROFILE.refused_lanes, "node-a-heavy": "test worker is unavailable"}
        with patch.dict(REFUSED_LANES, refused):
            for lane, reason in refused.items():
                with self.subTest(lane=lane):
                    with self.assertRaises(UsageError) as raised:
                        resolve_lane(lane, "worker", CODEX_LINUX)
                    self.assertEqual(str(raised.exception), f"lane {lane} is not selectable: {reason}")

    def test_a_lane_must_match_its_declared_target(self):
        with self.assertRaises(UsageError):
            resolve_lane(MAC_CODEX, "claude", COORDINATOR)

    def test_lanes_are_independent(self):
        engine = self.engine()
        claude_task = self.approved(engine).task
        review = self.approved(
            engine,
            mode="review",
            prompt="Review the change.",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
        ).task
        self.assertEqual(claude_task.lane, COORDINATOR_CLAUDE)
        self.assertEqual(review.lane, MAC_CODEX)
        queues = engine.queue()
        self.assertEqual([state.task_id for state in queues[COORDINATOR_CLAUDE]], [claude_task.task_id])
        self.assertEqual([state.task_id for state in queues[MAC_CODEX]], [review.task_id])


class QueueAcceptanceTests(TempCase):
    def test_coordinator_total_session_cap_counts_interactive_sessions(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        full = self.coordinator_executor()
        full.responses["probe-sessions"] = CommandOutcome(
            0, json.dumps([{"id": f"s-{index}"} for index in range(8)]).encode()
        )
        outcome = engine.execute(claimed.task_id, full)
        self.assertEqual(outcome.status, "running")
        self.assertFalse(any(call.purpose == "start-session" for call in full.calls))
        self.assertIn("8/8", outcome.detail)

    def test_coordinator_seventh_existing_session_still_allows_one_start(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        available = self.coordinator_executor()
        available.responses["probe-sessions"] = CommandOutcome(
            0, json.dumps([{"id": f"s-{index}"} for index in range(7)]).encode()
        )
        outcome = engine.execute(claimed.task_id, available)
        self.assertEqual(outcome.status, "running")
        self.assertTrue(any(call.purpose == "start-session" for call in available.calls))

    def test_malformed_coordinator_session_capacity_fails_closed(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        malformed = self.coordinator_executor()
        malformed.responses["probe-sessions"] = CommandOutcome(0, b"not json")
        outcome = engine.execute(claimed.task_id, malformed)
        self.assertEqual(outcome.status, "running")
        self.assertFalse(any(call.purpose == "start-session" for call in malformed.calls))
    def test_owner_preauthorization_queues_after_target_preflight(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        engine.authorize_when_ready(
            prepared.task_id, prepared.packet_sha256, request_id="req-preauth-1"
        )
        self.target_preflight(engine, prepared)
        state = engine.task(prepared.task_id)
        self.assertEqual(state.status, "queued")
        self.assertEqual(state.approval["channel"], "preauthorized")

    def test_preauthorization_recovers_target_preflight_race(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            memory_policy="clean",
        ).task
        self.target_preflight(engine, prepared)
        self.assertEqual(engine.task(prepared.task_id).status, "awaiting_approval")
        state = engine.authorize_when_ready(
            prepared.task_id, prepared.packet_sha256, request_id="req-preauth-race"
        )
        self.assertEqual(state.status, "queued")
        self.assertEqual(state.approval["channel"], "cli")

    def test_claude_delegation_queues_after_target_preflight_without_owner_approve(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        engine.delegate_authorize_when_ready(
            prepared.task_id,
            prepared.packet_sha256,
            request_id="delegate:test-child",
        )
        self.target_preflight(engine, prepared)
        state = engine.task(prepared.task_id)
        self.assertEqual(state.status, "queued")
        self.assertEqual(state.approval["channel"], "preauthorized")
        self.assertEqual(state.run_authorization["authorized_by"], "claude")

    def test_runner_skips_exact_delegation_until_authorization_event_is_visible(self):
        engine = self.engine()
        with patch.object(
            engine,
            "_delegate_authorize_in_transaction",
            side_effect=RuntimeError("broker crashed after task_prepared"),
        ):
            with self.assertRaisesRegex(RuntimeError, "broker crashed"):
                self.submit(
                    engine,
                    mode="implement",
                    source_agent="claude",
                    source_host=COORDINATOR,
                    target_agent="codex",
                    target_host=CODEX_MAC,
                    preflight_host=COORDINATOR,
                    delegate_authorize_request_id="delegate:visible-after-prepare",
                )
        prepared = next(iter(engine.snapshot().values()))
        self.assertIsNone(prepared.run_authorization)
        self.assertIs(prepared.packet["delegated_implement_intent"], True)
        self.assertNotIn(
            prepared.task_id,
            [state.task_id for state in engine.preflightable(MAC_CODEX)],
        )
        engine.delegate_authorize_when_ready(
            prepared.task_id,
            prepared.packet_sha256,
            request_id="delegate:visible-after-prepare",
        )
        self.assertIn(
            prepared.task_id,
            [state.task_id for state in engine.preflightable(MAC_CODEX)],
        )

    def test_authorization_gap_fence_does_not_hide_legacy_queued_work(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        with engine.ledger.transaction(True) as transaction:
            transaction.append(
                "approval_requested",
                prepared.task_id,
                {
                    "packet_sha256": prepared.packet_sha256,
                    "requested_by": "claude",
                    "channel": "cli",
                },
                "legacy-queued-approval-request",
            )
            transaction.append(
                "task_approved",
                prepared.task_id,
                {
                    "packet_sha256": prepared.packet_sha256,
                    "approved_by": "owner",
                    "channel": "cli",
                    "approval_id": "a" * 64,
                },
                "legacy-queued-approved",
            )
            transaction.append(
                "task_queued",
                prepared.task_id,
                {
                    "lane": prepared.lane,
                    "priority": prepared.priority,
                    "attempt": 1,
                    "reason": "approved",
                },
                "legacy-queued",
            )
        queued = engine.task(prepared.task_id)
        self.assertEqual(queued.status, "queued")
        self.assertIsNone(queued.run_authorization)
        self.assertIn(
            queued.task_id,
            [state.task_id for state in engine.preflightable(MAC_CODEX)],
        )

        self.target_preflight(engine, queued)
        self.assertEqual(engine.task(queued.task_id).status, "queued")

    def test_authorization_gap_fence_does_not_hide_legacy_prepared_work(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        self.assertIs(prepared.packet["delegated_implement_intent"], False)
        self.assertIn(
            prepared.task_id,
            [state.task_id for state in engine.preflightable(MAC_CODEX)],
        )

    def test_runner_recovers_only_the_stranded_legacy_preflight_receipt(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:legacy-recovery",
        ).task
        with engine.ledger.transaction(True) as transaction:
            transaction.append(
                "task_failed",
                prepared.task_id,
                {
                    "reason": "legacy target preflight failure",
                    "stage": "target_preflight",
                    "exit_code": None,
                    "result_id": None,
                    "attempt": 0,
                },
                "target-preflight-fail:1",
            )
        retried = engine.retry(prepared.task_id, "exact owner retry").task
        receipt = engine._unsupported_target_receipt(
            retried,
            1,
            hash_object(list(retried.packet["scope"])),
            "the exact-base source export semantically refused the signed transfer",
        )
        receipt_sha = hash_object(receipt)
        with engine.ledger.transaction(True) as transaction:
            transaction.append(
                "target_preflight_recorded",
                retried.task_id,
                {
                    "attempt": 1,
                    "packet_sha256": retried.packet_sha256,
                    "target_host": CODEX_MAC,
                    "provider": "codex",
                    "ok": False,
                    "checked_at": receipt["checked_at"],
                    "receipt_sha256": receipt_sha,
                    "receipt": receipt,
                    "binding_facts": engine._target_binding(receipt),
                    "detail": engine._receipt_failure_detail(receipt),
                },
                f"target-preflight:1:{receipt_sha}",
            )
        stranded = engine.task(retried.task_id)
        self.assertEqual(
            [item.task_id for item in engine.recoverable_target_preflights(MAC_CODEX)],
            [stranded.task_id],
        )
        recovered = engine.recover_target_preflight(stranded.task_id)
        self.assertIsNone(recovered.target_preflight)
        with self.assertRaises(ConflictError):
            engine.recover_target_preflight(stranded.task_id)
        events = [
            item["event"]
            for item in engine.ledger.read_verified()
            if item["task_id"] == stranded.task_id
        ]
        self.assertEqual(events.count("target_preflight_recovery_requested"), 1)

    def test_only_fixed_delegation_may_snapshot_a_dirty_source(self):
        engine = self.engine(git=self.fake_git(dirty=[" M unrelated.txt"]))
        delegated = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:dirty-source",
        ).task
        self.assertTrue(delegated.preflight["facts"]["worktree_dirty"])
        self.assertEqual(
            delegated.preflight["facts"]["source_snapshot_policy"],
            "exact-base-unchanged",
        )
        self.assertTrue(delegated_base_transfer_allowed(delegated))
        self.assertEqual(delegated.run_authorization["authorized_by"], "claude")

        ordinary = self.engine(git=self.fake_git(dirty=[" M unrelated.txt"]))
        with self.assertRaisesRegex(AiLinkError, "checkout_clean"):
            self.submit(
                ordinary,
                mode="implement",
                source_agent="claude",
                source_host=COORDINATOR,
                target_agent="codex",
                target_host=CODEX_MAC,
                preflight_host=COORDINATOR,
            )

        wrong_shape = self.engine(git=self.fake_git(dirty=[" M unrelated.txt"]))
        with self.assertRaisesRegex(AiLinkError, "checkout_clean"):
            self.submit(
                wrong_shape,
                mode="implement",
                source_agent="claude",
                source_host=COORDINATOR,
                target_agent="claude",
                target_host=COORDINATOR,
                preflight_host=COORDINATOR,
                delegate_authorize_request_id="delegate:wrong-dirty-shape",
            )

    def test_inherited_read_only_missing_base_exports_imports_repreflights_and_queues(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="review",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            memory_policy="clean",
            delegation_origin="standing-policy",
            inherited_authorize_request_id="delegate:missing-base",
        ).task
        packet = prepared.packet
        attempt = prepared.attempt + 1

        def target(ok: bool) -> bytes:
            checks = {
                "base_present": ok,
                "branch_available": True,
                "worktree_available": True,
                "resources": True,
                "codex": True,
                "restore_helper": True,
                "repo_identity": True,
            }
            receipt = {
                "protocol_version": 1,
                "task_id": prepared.task_id,
                "attempt": attempt,
                "packet_sha256": prepared.packet_sha256,
                "base_sha": packet["base_sha"],
                "mode": packet["mode"],
                "scope_sha256": hash_object(list(packet["scope"])),
                "repo_identity": packet["repo_identity"],
                "expected_repo_identity": packet["repo_identity"],
                "project": engine.remote_project(prepared),
                "branch": f"ai-link/{prepared.task_id.removeprefix('task-')}/attempt-{attempt}",
                "worktree": f"/tmp/worktrees/{prepared.task_id.removeprefix('task-')}/attempt-{attempt}",
                "host": CODEX_MAC,
                "checked_at": engine._clock().astimezone(dt.timezone.utc).isoformat(
                    timespec="seconds"
                ).replace("+00:00", "Z"),
                "endpoint_sha256": "e" * 64,
                "features": {"exact_base_import": 1},
                "ok": ok,
                "checks": checks,
                "facts": {},
            }
            return canonical_json(receipt)

        pack_sha = "c" * 64
        pack_bytes = 4096
        exported = canonical_json(
            {
                "schema_version": 1,
                "state": "ready",
                "task_id": prepared.task_id,
                "attempt": attempt,
                "packet_sha256": prepared.packet_sha256,
                "base_sha": packet["base_sha"],
                "repo_identity": packet["repo_identity"],
                "pack_sha256": pack_sha,
                "pack_bytes": pack_bytes,
                "spool_path": str(spool_path(prepared.task_id, attempt)),
                "source_head": packet["base_sha"],
                "source_head_unchanged": True,
                "source_index_unchanged": True,
                "source_worktree_unchanged": True,
            }
        )
        imported = canonical_json(
            {
                "schema_version": 1,
                "state": "imported",
                "task_id": prepared.task_id,
                "project": engine.remote_project(prepared),
                "attempt": attempt,
                "packet_sha256": prepared.packet_sha256,
                "base_sha": packet["base_sha"],
                "repo_identity": packet["repo_identity"],
                "pack_sha256": pack_sha,
                "pack_bytes": pack_bytes,
                "pack_id": "d" * 40,
                "quarantine_ref": (
                    f"refs/ai-link/import/{prepared.task_id.removeprefix('task-')}"
                    f"/attempt-{attempt}"
                ),
                "head_unchanged": True,
                "index_unchanged": True,
                "worktree_unchanged": True,
                "closure_complete": True,
                "host": CODEX_MAC,
            }
        )
        preflights = iter((target(False), target(True)))

        def respond(command):
            if command.purpose == "codex-target-preflight":
                return CommandOutcome(0, next(preflights))
            if command.purpose == "export-base":
                return CommandOutcome(0, exported)
            if command.purpose == "codex-import-base":
                return CommandOutcome(0, imported)
            if command.purpose == "base-spool-cleanup":
                return CommandOutcome(
                    0,
                    canonical_json(
                        {
                            "attempt": attempt,
                            "state": "cleaned",
                            "task_id": prepared.task_id,
                        }
                    ),
                )
            return None

        executor = FakeExecutor(handler=respond)
        outcome = engine.target_preflight(prepared.task_id, executor)
        self.assertEqual(outcome.status, "queued", outcome.detail)
        state = engine.task(prepared.task_id)
        self.assertEqual(state.approval["channel"], "preauthorized")
        self.assertEqual(
            [call.purpose for call in executor.calls],
            [
                "codex-target-preflight",
                "export-base",
                "codex-import-base",
                "base-spool-cleanup",
                "codex-target-preflight",
            ],
        )
        self.assertIsNotNone(executor.calls[2].stdin_file)
        self.assertIsNone(executor.calls[2].stdin)
        claimed = engine.claim(state.lane, task_id=state.task_id)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.attempt, attempt)

    def test_incremental_import_missing_have_retires_spool_then_retries_full_once(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="review",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            memory_policy="clean",
            delegation_origin="standing-policy",
            inherited_authorize_request_id="delegate:incremental-gc-fallback",
        ).task
        attempt = prepared.attempt + 1
        have_sha = "c" * 40
        packet = prepared.packet

        def target(ok: bool) -> bytes:
            receipt = json.loads(mac_preflight_receipt(engine, prepared, base_present=ok))
            if not ok:
                receipt["features"]["incremental_base_import"] = 1
                receipt["facts"]["incremental_base_have_sha"] = have_sha
            return canonical_json(receipt)

        def exported(*, incremental: bool) -> bytes:
            digest = "d" * 64 if incremental else "e" * 64
            record = {
                "schema_version": 2 if incremental else 1,
                "state": "ready",
                "task_id": prepared.task_id,
                "attempt": attempt,
                "packet_sha256": prepared.packet_sha256,
                "base_sha": packet["base_sha"],
                "repo_identity": packet["repo_identity"],
                "pack_sha256": digest,
                "pack_bytes": 4096,
                "spool_path": str(spool_path(prepared.task_id, attempt)),
                "source_head": packet["base_sha"],
                "source_head_unchanged": True,
                "source_index_unchanged": True,
                "source_worktree_unchanged": True,
            }
            if incremental:
                record["have_sha"] = have_sha
            return canonical_json(record)

        def imported(*, incremental: bool) -> bytes:
            record = {
                "schema_version": 2 if incremental else 1,
                "state": "imported",
                "task_id": prepared.task_id,
                "project": engine.remote_project(prepared),
                "attempt": attempt,
                "packet_sha256": prepared.packet_sha256,
                "base_sha": packet["base_sha"],
                "repo_identity": packet["repo_identity"],
                "pack_sha256": "d" * 64 if incremental else "e" * 64,
                "pack_bytes": 4096,
                "pack_id": "f" * 40,
                "quarantine_ref": (
                    f"refs/ai-link/import/{prepared.task_id.removeprefix('task-')}"
                    f"/attempt-{attempt}"
                ),
                "head_unchanged": True,
                "index_unchanged": True,
                "worktree_unchanged": True,
                "closure_complete": True,
                "host": CODEX_MAC,
            }
            if incremental:
                record["have_sha"] = have_sha
            return canonical_json(record)

        preflights = iter((target(False), target(True)))
        exports = iter((exported(incremental=True), exported(incremental=False)))
        import_results = iter((CommandOutcome(76, b"", b"advertised have disappeared"),
                               CommandOutcome(0, imported(incremental=False))))

        def respond(command):
            if command.purpose == "codex-target-preflight":
                return CommandOutcome(0, next(preflights))
            if command.purpose == "export-base":
                return CommandOutcome(0, next(exports))
            if command.purpose == "codex-import-base":
                return next(import_results)
            if command.purpose == "base-spool-cleanup":
                return CommandOutcome(0, canonical_json({
                    "attempt": attempt, "state": "cleaned", "task_id": prepared.task_id,
                }))
            return None

        executor = FakeExecutor(handler=respond)
        outcome = engine.target_preflight(prepared.task_id, executor)
        self.assertEqual(outcome.status, "queued", outcome.detail)
        self.assertEqual(
            [call.purpose for call in executor.calls],
            [
                "codex-target-preflight", "export-base", "codex-import-base",
                "base-spool-cleanup", "export-base", "codex-import-base",
                "base-spool-cleanup", "codex-target-preflight",
            ],
        )
        exports = [call for call in executor.calls if call.purpose == "export-base"]
        self.assertEqual(exports[0].argv[-1], have_sha)
        self.assertEqual(exports[1].argv[-1], packet["repo_identity"])
        imports = [call for call in executor.calls if call.purpose == "codex-import-base"]
        self.assertIn(have_sha, imports[0].argv)
        self.assertNotIn(have_sha, imports[1].argv)

    def test_legacy_implement_missing_base_still_invokes_exact_import(self):
        engine = self.engine()
        prepared = self.submit(
            engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
        ).task
        prepared = engine.delegate_authorize_when_ready(
            prepared.task_id, prepared.packet_sha256, request_id="delegate:legacy-import",
        )
        receipts = iter((
            mac_preflight_receipt(engine, prepared, base_present=False),
            mac_preflight_receipt(engine, prepared, base_present=True),
        ))
        executor = FakeExecutor(handler=lambda command: (
            CommandOutcome(0, next(receipts))
            if command.purpose == "codex-target-preflight" else None
        ))
        with patch.object(engine, "_import_missing_base") as imported:
            outcome = engine.target_preflight(prepared.task_id, executor)
        self.assertEqual(outcome.status, "queued", outcome.detail)
        imported.assert_called_once()

    def test_retry_auto_binds_a_legacy_exact_delegation_without_changing_packet(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            scope=["src/exact-fix.py"],
        ).task
        packet = dict(prepared.packet)
        self.assertIsNone(prepared.run_authorization)
        failed = engine.target_preflight(
            prepared.task_id,
            FakeExecutor(
                responses={
                    "codex-target-preflight": CommandOutcome(
                        0,
                        mac_preflight_receipt(
                            engine, prepared, base_present=False
                        ),
                    )
                }
            ),
        )
        self.assertEqual(failed.status, "failed")
        self.assertEqual(engine.task(prepared.task_id).attempt, 0)

        retried = engine.retry(
            prepared.task_id,
            "recover exact authorized delegation",
        ).task
        self.assertEqual(retried.status, "prepared")
        self.assertEqual(retried.packet, packet)
        self.assertEqual(retried.run_authorization["authorized_by"], "owner")
        self.assertTrue(delegated_base_transfer_allowed(retried))

    def test_repeated_attempt_one_preflight_failures_use_receipt_bound_keys(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        first = engine.target_preflight(
            prepared.task_id,
            FakeExecutor(
                responses={
                    "codex-target-preflight": CommandOutcome(
                        0, mac_preflight_receipt(engine, prepared, base_present=False)
                    )
                }
            ),
        )
        self.assertEqual(first.status, "failed")
        retried = engine.retry(prepared.task_id, "same task exact retry").task
        second = engine.target_preflight(
            retried.task_id,
            FakeExecutor(
                responses={
                    "codex-target-preflight": CommandOutcome(
                        0, mac_preflight_receipt(engine, retried, base_present=False)
                    ),
                    "export-base": CommandOutcome(65, b"", b"source advanced"),
                    "base-spool-cleanup": CommandOutcome(
                        0,
                        canonical_json(
                            {"attempt": 1, "state": "absent", "task_id": retried.task_id}
                        ),
                    ),
                }
            ),
        )
        self.assertEqual(second.status, "failed")
        keys = engine.task(retried.task_id).idempotency_keys
        self.assertEqual(len([key for key in keys if key.startswith("target-preflight-fail:1:")]), 2)

    def test_identical_target_refusal_can_fail_each_retry_before_claim(self):
        engine = self.engine()
        task = self.submit(engine, mode="implement", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC).task
        receipt = json.loads(mac_preflight_receipt(engine, task, base_present=True))
        receipt["checks"]["branch_available"] = False
        receipt["ok"] = False
        executor = FakeExecutor(responses={
            "codex-target-preflight": CommandOutcome(0, canonical_json(receipt)),
        })
        for retry in range(3):
            self.assertEqual(engine.target_preflight(task.task_id, executor).status, "failed")
            self.assertEqual(engine.task(task.task_id).attempt, 0)
            if retry < 2:
                self.assertEqual(engine.retry(task.task_id, "retry refusal").task.status, "prepared")

    def test_base_pack_receipt_accepts_a_stable_source_head_different_from_base(self):
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        receipt = {
            "schema_version": 1,
            "state": "ready",
            "task_id": task_id,
            "attempt": 1,
            "packet_sha256": "b" * 64,
            "base_sha": BASE_SHA,
            "repo_identity": "github.com/example/demo",
            "pack_sha256": "c" * 64,
            "pack_bytes": 4096,
            "spool_path": str(spool_path(task_id, 1)),
            "source_head": "d" * 40,
            "source_head_unchanged": True,
            "source_index_unchanged": True,
            "source_worktree_unchanged": True,
        }
        parsed = BasePackReceipt.parse(
            canonical_json(receipt),
            task_id=task_id,
            attempt=1,
            packet_sha256="b" * 64,
            base_sha=BASE_SHA,
            repo_identity="github.com/example/demo",
        )
        self.assertEqual(parsed.base_sha, BASE_SHA)
        self.assertEqual(parsed.source_head, "d" * 40)
        incremental = {**receipt, "schema_version": 2, "have_sha": BASE_SHA}
        parsed_incremental = BasePackReceipt.parse(
            canonical_json(incremental),
            task_id=task_id,
            attempt=1,
            packet_sha256="b" * 64,
            base_sha=BASE_SHA,
            repo_identity="github.com/example/demo",
        )
        self.assertEqual(parsed_incremental.have_sha, BASE_SHA)
        incremental["have_sha"] = None
        with self.assertRaisesRegex(AiLinkError, "malformed have SHA"):
            BasePackReceipt.parse(
                canonical_json(incremental),
                task_id=task_id,
                attempt=1,
                packet_sha256="b" * 64,
                base_sha=BASE_SHA,
                repo_identity="github.com/example/demo",
            )
        receipt["source_head"] = "not-a-commit"
        with self.assertRaisesRegex(AiLinkError, "no source HEAD"):
            BasePackReceipt.parse(
                canonical_json(receipt),
                task_id=task_id,
                attempt=1,
                packet_sha256="b" * 64,
                base_sha=BASE_SHA,
                repo_identity="github.com/example/demo",
            )

    def test_delegated_already_present_base_never_exports_or_imports(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        engine.delegate_authorize_when_ready(
            prepared.task_id, prepared.packet_sha256, request_id="delegate:present-base"
        )
        with patch.object(engine, "_import_missing_base") as imported:
            self.target_preflight(engine, prepared)
        imported.assert_not_called()
        self.assertEqual(engine.task(prepared.task_id).status, "queued")

    def test_exact_base_semantic_refusal_is_terminal_but_outage_retries(self):
        for error, expected_status in (
            (ConflictError("signed pack mismatch"), "failed"),
            (UnavailableError("transport offline"), "prepared"),
        ):
            with self.subTest(error=type(error).__name__):
                engine = self.engine()
                prepared = self.submit(
                    engine,
                    mode="implement",
                    source_agent="claude",
                    source_host=COORDINATOR,
                    target_agent="codex",
                    target_host=CODEX_MAC,
                    preflight_host=COORDINATOR,
                    delegate_authorize_request_id="delegate:classified-base",
                ).task
                executor = FakeExecutor(
                    responses={
                        "codex-target-preflight": CommandOutcome(
                            0, mac_preflight_receipt(engine, prepared, base_present=False)
                        )
                    }
                )
                with patch.object(engine, "_import_missing_base", side_effect=error):
                    outcome = engine.target_preflight(prepared.task_id, executor)
                self.assertEqual(outcome.status, expected_status)
                current = engine.task(prepared.task_id)
                self.assertEqual(current.status, expected_status)
                if expected_status == "failed":
                    self.assertEqual(current.failure["stage"], "target_preflight")
                else:
                    self.assertIsNone(current.target_preflight)

    def test_transport_preflight_retries_promptly_and_keeps_safe_diagnostics(self):
        now = [dt.datetime(2026, 9, 16, 10, 0, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        task = self.submit(
            engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:transport-retry",
        ).task
        for _ in range(12):
            outcome = engine.target_preflight(task.task_id, FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(255, b"", b"Connection closed; secret=hidden")
            }))
            self.assertEqual(outcome.status, "prepared")
            self.assertIn(f"host {CODEX_MAC}, exit 255", outcome.detail)
            self.assertNotIn("secret=hidden", outcome.detail)
            current = engine.task(task.task_id)
            self.assertIsNone(current.target_preflight_retry_at)
            self.assertEqual(current.target_preflight_failures, 0)
            self.assertEqual(current.attempt, 0)
            self.assertEqual(len(engine.preflightable(MAC_CODEX)), 1)
            now[0] += dt.timedelta(seconds=30)
        self.target_preflight(engine, task)
        self.assertEqual(engine.task(task.task_id).status, "queued")

    def test_resource_refusal_waits_without_import_then_same_task_can_start(self):
        for base_present in (True, False):
            with self.subTest(base_present=base_present):
                now = [dt.datetime(2026, 10, 11, 17, tzinfo=dt.timezone.utc)]
                engine = self.engine(clock=lambda: now[0])
                task = self.submit(
                    engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                    target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                    delegate_authorize_request_id=f"delegate:resources-{base_present}",
                ).task
                receipt = json.loads(mac_preflight_receipt(engine, task, base_present=base_present))
                receipt["ok"] = False
                receipt["checks"]["resources"] = False
                receipt["facts"]["resource_detail"] = CPU_CAPACITY_DETAIL
                executor = FakeExecutor(responses={
                    "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))
                })
                with patch.object(engine, "_import_missing_base") as imported:
                    outcome = engine.target_preflight(task.task_id, executor)
                imported.assert_not_called()
                self.assertEqual(outcome.status, "prepared")
                self.assertNotIn("secret", outcome.detail)
                state = engine.task(task.task_id)
                self.assertEqual(state.attempt, 0)
                self.assertIsNone(state.target_preflight)
                self.assertIsNone(state.failure)
                self.assertEqual(state.target_preflight_retry_at, "2026-10-11T17:00:30Z")
                self.assertNotIn(task.task_id, {s.task_id for s in engine.preflightable(MAC_CODEX)})
                now[0] += dt.timedelta(seconds=30)
                replayed = self.engine(clock=lambda: now[0])
                self.assertIn(task.task_id, {s.task_id for s in replayed.preflightable(MAC_CODEX)})
                self.target_preflight(replayed, replayed.task(task.task_id))
                self.assertEqual(replayed.task(task.task_id).status, "queued")

    def test_cpu_busy_outlives_retry_budget_without_failing_or_losing_load_detail(self):
        now = [dt.datetime(2026, 10, 15, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:cpu-capacity").task
        receipt = json.loads(mac_preflight_receipt(engine, task, base_present=True))
        receipt["ok"] = False
        receipt["checks"]["resources"] = False
        receipt["facts"]["resource_detail"] = CPU_CAPACITY_DETAIL
        from fleet_marshal.events import MAX_TARGET_PREFLIGHT_DEFERRALS
        for _ in range(MAX_TARGET_PREFLIGHT_DEFERRALS + 3):
            outcome = engine.target_preflight(task.task_id, FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))}))
            self.assertEqual(outcome.exit_code, 75, repr(outcome))
            self.assertIn("load1=31.20, threshold=16", outcome.detail)
            state = engine.task(task.task_id)
            self.assertIsNone(state.failure)
            self.assertEqual(state.attempt, 0)
            now[0] += dt.timedelta(seconds=30)
        self.assertEqual(state.target_preflight_errors, 0)
        legacy = copy.deepcopy(engine.ledger.read_verified())
        for record in legacy:
            if record['event'] == 'target_preflight_deferred':
                record['payload'].pop('capacity_wait', None)
        self.assertEqual(project(legacy)[task.task_id].target_preflight_errors, 0)
        outcome = engine.target_preflight(task.task_id, FakeExecutor(responses={
            "codex-target-preflight": CommandOutcome(70, b"", b"temporary helper failure")}))
        state = engine.task(task.task_id)
        self.assertIsNone(state.failure, repr(outcome))
        self.assertEqual(state.target_preflight_errors, 1)
        now[0] += dt.timedelta(seconds=300)
        self.target_preflight(engine, state)
        self.assertEqual(engine.task(task.task_id).status, "queued")

    def test_resource_wait_does_not_hide_other_failed_or_missing_checks(self):
        engine = self.engine()
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR).task
        original = json.loads(mac_preflight_receipt(engine, task, base_present=True))
        original["ok"] = False
        original["checks"]["resources"] = False
        for reason in ("worker low on disk", "provider capacity helper is unavailable",
                       "bounded Codex user slice is unavailable", "CPU load is unavailable", ""):
            original["facts"]["resource_detail"] = reason
            self.assertFalse(engine._resource_preflight_wait(original, allow_import=True), reason)
        original["facts"]["resource_detail"] = CPU_CAPACITY_DETAIL
        self.assertTrue(engine._resource_preflight_wait(original, allow_import=True))
        for key in ("branch_available", "worktree_available", "codex", "restore_helper",
                    "repo_identity", "unknown_gate"):
            receipt = copy.deepcopy(original)
            receipt["checks"][key] = False
            self.assertFalse(engine._resource_preflight_wait(receipt, allow_import=True), key)
        receipt = copy.deepcopy(original)
        del receipt["checks"]["codex"]
        self.assertFalse(engine._resource_preflight_wait(receipt, allow_import=True))
        original["checks"]["base_present"] = False
        self.assertFalse(engine._resource_preflight_wait(original, allow_import=False))
        original["features"] = {}
        self.assertFalse(engine._resource_preflight_wait(original, allow_import=True))
        original["checks"]["base_present"] = True
        original["protocol_version"] = 2
        self.assertFalse(engine._resource_preflight_wait(original, allow_import=True))

    def test_missing_base_after_import_is_not_hidden_by_resource_wait(self):
        engine = self.engine()
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                           delegate_authorize_request_id="delegate:import-base-still-missing").task
        after = json.loads(mac_preflight_receipt(engine, task, base_present=False))
        after["checks"]["resources"] = False
        receipts = iter((mac_preflight_receipt(engine, task, base_present=False), canonical_json(after)))
        with patch.object(engine, "_import_missing_base") as imported:
            outcome = engine.target_preflight(task.task_id, FakeExecutor(
                handler=lambda cmd: CommandOutcome(0, next(receipts))))
        imported.assert_called_once()
        self.assertEqual(outcome.status, "failed")
        self.assertEqual(engine.task(task.task_id).target_preflight_failures, 0)

    def test_environment_resource_failure_uses_bounded_error_budget(self):
        now = [dt.datetime(2026, 10, 11, 17, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                           delegate_authorize_request_id="delegate:broken-environment").task
        for _ in range(20):
            receipt = json.loads(mac_preflight_receipt(engine, engine.task(task.task_id), base_present=True))
            receipt["ok"] = False
            receipt["checks"]["resources"] = False
            receipt["facts"]["resource_detail"] = "provider capacity helper is unavailable"
            engine.target_preflight(task.task_id, FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))}))
            state = engine.task(task.task_id)
            self.assertGreater(state.target_preflight_errors, 0)
            if state.status == "failed":
                break
            now[0] += dt.timedelta(days=1)
        self.assertEqual(state.status, "failed")
        self.assertEqual(state.attempt, 0)

    def test_legacy_resource_text_does_not_prove_cpu_capacity_wait(self):
        from fleet_marshal.state import _capacity_wait
        self.assertFalse(_capacity_wait({'detail': 'Pro resources insufficient; waiting for capacity'}))
        cpu = {'detail': CPU_CAPACITY_DETAIL}
        self.assertTrue(_capacity_wait(cpu))
        self.assertFalse(_capacity_wait({**cpu, 'capacity_wait': False}))
        self.assertTrue(_capacity_wait({'detail': 'typed wait', 'capacity_wait': True}))

    def test_resource_wait_never_exhausts_or_starts_a_model(self):
        now = [dt.datetime(2026, 10, 11, 17, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                           delegate_authorize_request_id="delegate:resource-budget").task
        for _ in range(12):
            receipt = json.loads(mac_preflight_receipt(engine, engine.task(task.task_id), base_present=True))
            receipt["ok"] = False
            receipt["checks"]["resources"] = False
            receipt["facts"]["resource_detail"] = CPU_CAPACITY_DETAIL
            outcome = engine.target_preflight(task.task_id, FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))}))
            state = engine.task(task.task_id)
            self.assertEqual(state.attempt, 0)
            self.assertEqual(outcome.status, "prepared", repr(outcome))
            self.assertIsNone(state.failure)
            now[0] += dt.timedelta(seconds=30)
            self.assertEqual(state.target_preflight_retry_at, now[0].isoformat().replace("+00:00", "Z"))

    def test_resource_shortage_after_exact_base_import_still_waits(self):
        engine = self.engine()
        task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                           target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                           delegate_authorize_request_id="delegate:post-import-resources").task
        after = json.loads(mac_preflight_receipt(engine, task, base_present=True))
        after["ok"] = False
        after["checks"]["resources"] = False
        after["facts"]["resource_detail"] = CPU_CAPACITY_DETAIL
        receipts = iter((mac_preflight_receipt(engine, task, base_present=False), canonical_json(after)))
        executor = FakeExecutor(handler=lambda cmd: CommandOutcome(0, next(receipts)))
        with patch.object(engine, "_import_missing_base") as imported:
            outcome = engine.target_preflight(task.task_id, executor)
        imported.assert_called_once()
        self.assertEqual(outcome.status, "prepared")
        self.assertEqual(engine.task(task.task_id).attempt, 0)

    def test_resource_shortage_cannot_bypass_binding_or_cancellation(self):
        for invalid in ("binding", "cancel"):
            engine = self.engine()
            task = self.submit(engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                               target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                               delegate_authorize_request_id="delegate:resource-" + invalid).task
            receipt = json.loads(mac_preflight_receipt(engine, task, base_present=True))
            receipt["ok"] = False
            receipt["checks"]["resources"] = False
            if invalid == "binding":
                receipt["scope_sha256"] = "f" * 64
            executor = FakeExecutor(responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt))
            }, on_run=(lambda _: engine.cancel(task.task_id, "owner cancel")) if invalid == "cancel" else None)
            if invalid == "cancel":
                with self.assertRaises(ConflictError):
                    engine.target_preflight(task.task_id, executor)
                self.assertEqual(engine.task(task.task_id).status, "cancelled")
            else:
                self.assertEqual(engine.target_preflight(task.task_id, executor).status, "failed")
            self.assertEqual(engine.task(task.task_id).target_preflight_failures, 0)

    def test_legacy_transport_timer_is_ignored_after_replay_but_auth_is_not(self):
        engine = self.engine()
        for detail, eligible in ((f"host {CODEX_MAC}, exit 255: no route to host", True),
                                 (f"host {CODEX_MAC}, exit 255: permission denied (publickey)", False)):
            task = self.submit(
                engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
                target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
                delegate_authorize_request_id="delegate:legacy-" + str(eligible),
            ).task
            engine._defer_target_preflight(task, detail=detail, exit_code=255)
            replayed = self.engine()
            self.assertEqual(task.task_id in {s.task_id for s in replayed.preflightable(MAC_CODEX)}, eligible)

    def test_operational_preflight_failures_back_off_durably_without_hot_loop(self):
        now = [dt.datetime(2026, 8, 18, 10, 0, tzinfo=dt.timezone.utc)]
        engine = self.engine(clock=lambda: now[0])
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:durable-target-backoff",
        ).task
        first = engine.target_preflight(
            prepared.task_id,
            FakeExecutor(
                responses={"codex-target-preflight": CommandOutcome(70, b"", b"tool failed")}
            ),
        )
        self.assertEqual(first.exit_code, 70)
        deferred = engine.task(prepared.task_id)
        self.assertEqual(deferred.target_preflight_failures, 1)
        self.assertEqual(deferred.target_preflight_retry_at, "2026-08-18T10:05:00Z")
        self.assertEqual(engine.preflightable(MAC_CODEX), [])
        with self.assertRaisesRegex(ConflictError, "phase changed"):
            engine._defer_target_preflight(
                prepared,
                detail="concurrent stale target preflight",
                exit_code=70,
            )

        # A fresh Engine replays the ledger and observes the same cooldown.
        replayed = self.engine(clock=lambda: now[0])
        self.assertEqual(replayed.preflightable(MAC_CODEX), [])
        now[0] += dt.timedelta(seconds=301)
        self.assertEqual(
            [state.task_id for state in replayed.preflightable(MAC_CODEX)],
            [prepared.task_id],
        )
        second = replayed.target_preflight(
            prepared.task_id,
            FakeExecutor(
                responses={"codex-target-preflight": CommandOutcome(75, b"", b"checkout drift")}
            ),
        )
        self.assertEqual(second.exit_code, 75)
        self.assertEqual(replayed.task(prepared.task_id).target_preflight_failures, 2)
        for failure_number in range(3, 9):
            retry_at = replayed.task(prepared.task_id).target_preflight_retry_at
            self.assertIsNotNone(retry_at)
            now[0] = dt.datetime.fromisoformat(retry_at.replace("Z", "+00:00"))
            retried = replayed.target_preflight(
                prepared.task_id,
                FakeExecutor(
                    responses={
                        "codex-target-preflight": CommandOutcome(
                            70 if failure_number % 2 else 75,
                            b"",
                            b"still operationally unavailable",
                        )
                    }
                ),
            )
            self.assertEqual(retried.status, "prepared")
            self.assertEqual(
                replayed.task(prepared.task_id).target_preflight_failures,
                failure_number,
            )
        now[0] = dt.datetime.fromisoformat(
            replayed.task(prepared.task_id).target_preflight_retry_at.replace(
                "Z", "+00:00"
            )
        )
        exhausted = replayed.target_preflight(
            prepared.task_id,
            FakeExecutor(
                responses={"codex-target-preflight": CommandOutcome(70, b"", b"still down")}
            ),
        )
        self.assertEqual(exhausted.status, "failed")
        self.assertEqual(exhausted.exit_code, 70)
        self.assertEqual(
            replayed.task(prepared.task_id).failure["reason"],
            "operational target preflight retry budget exhausted",
        )
        self.assertEqual(replayed.preflightable(MAC_CODEX), [])
        retried = replayed.retry(
            prepared.task_id,
            "owner requests another bounded operational preflight cycle",
        ).task
        self.assertEqual(retried.target_preflight_failures, 0)
        restarted = replayed.target_preflight(
            retried.task_id,
            FakeExecutor(
                responses={"codex-target-preflight": CommandOutcome(70, b"", b"still down")}
            ),
        )
        self.assertEqual(restarted.status, "prepared")
        self.assertEqual(replayed.task(retried.task_id).target_preflight_failures, 1)
        self.assertEqual(
            len(
                [
                    key
                    for key in replayed.task(retried.task_id).idempotency_keys
                    if key.startswith("target-preflight-defer:1:")
                ]
            ),
            9,
        )

    def test_old_mac_endpoint_missing_base_feature_defers_without_exporting(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:old-endpoint-feature-gate",
        ).task
        old_receipt = json.loads(
            mac_preflight_receipt(engine, prepared, base_present=False)
        )
        old_receipt.pop("features")
        executor = FakeExecutor(
            responses={
                "codex-target-preflight": CommandOutcome(0, canonical_json(old_receipt))
            }
        )
        outcome = engine.target_preflight(prepared.task_id, executor)
        self.assertEqual(outcome.status, "prepared")
        self.assertEqual(outcome.exit_code, 75)
        self.assertEqual([call.purpose for call in executor.calls], ["codex-target-preflight"])
        self.assertEqual(engine.task(prepared.task_id).target_preflight_failures, 1)

    def test_exact_base_exit_codes_have_stable_semantic_classification(self):
        with self.assertRaises(ConflictError) as conflict:
            self.engine()._raise_base_boundary_failure("test", 65)
        self.assertEqual(
            str(conflict.exception),
            "the exact-base test semantically refused the signed transfer",
        )
        for exit_code in (64, 69, 70, 75, 77, 124):
            with self.subTest(exit_code=exit_code):
                with self.assertRaises(UnavailableError) as unavailable:
                    self.engine()._raise_base_boundary_failure("test", exit_code)
                self.assertEqual(
                    str(unavailable.exception),
                    f"the exact-base test boundary is unavailable (exit {exit_code})",
                )

    def test_exact_base_boundary_details_use_only_known_labels_and_hash_unknown_stderr(self):
        raw = b"unsafe entry in exact-base spool root: /srv/private/pack"
        with self.assertRaises(ConflictError) as known:
            self.engine()._raise_base_boundary_failure("source export", 65, raw)
        self.assertIn("unsafe entry in exact-base spool root", str(known.exception))
        self.assertNotIn("/srv/private/pack", str(known.exception))

        secret = b"password=hunter2 /home/private/project"
        with self.assertRaises(UnavailableError) as unknown:
            self.engine()._raise_base_boundary_failure("macOS import", 70, secret)
        self.assertNotIn("hunter2", str(unknown.exception))
        self.assertNotIn("/home/private/project", str(unknown.exception))
        self.assertIn("unclassified stderr (withheld)", str(unknown.exception))
        self.assertIn(hashlib.sha256(secret).hexdigest(), str(unknown.exception))
        self.assertEqual(unknown.exception.boundary_exit_code, 70)

        with self.assertRaises(ConflictError) as capability:
            self.engine()._raise_base_boundary_failure(
                "source export", 65,
                b"remote capability refused: AiLinkError: the remote capability "
                b"operands differ from authoritative state",
            )
        self.assertIn(
            "remote capability operands differ from authoritative state",
            str(capability.exception),
        )

    def test_source_export_boundary_failure_passes_sanitized_stderr(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:boundary-detail",
        ).task
        executor = FakeExecutor(responses={
            "export-base": CommandOutcome(
                65, b"", b"unsafe entry in exact-base spool root"
            )
        })
        with self.assertRaises(ConflictError) as raised:
            engine._import_missing_base(prepared, executor)
        self.assertIn("unsafe entry in exact-base spool root", str(raised.exception))
        self.assertEqual(executor.calls[0].purpose, "export-base")

    def test_source_export_failure_keeps_safe_detail_and_withholds_secrets(self):
        safe = "cannot prove exact-base source state: fatal: Needed a single revision"
        fixture_userinfo = ":".join(("agent", "fixture"))
        diagnostics = (
            (safe, safe),
            ("progress\n\t" + safe + "\x00\n", safe),
            (f"fatal: https://{fixture_userinfo}@host.invalid/repo", "fatal: https://host.invalid/repo"),
            ("я" * 200, "я" * 128),
            (safe + " token=fixture", "unclassified stderr (withheld)"),
            ("я" * 200 + " token=fixture", "unclassified stderr (withheld)"),
            ("Authorization: Bearer fixture", "unclassified stderr (withheld)"),
        )
        for raw, expected in diagnostics:
            with self.subTest(diagnostic=raw):
                with self.assertRaises(ConflictError) as raised:
                    self.engine()._raise_base_boundary_failure(
                        "source export", 65, raw.encode())
                detail = str(raised.exception).split("stderr: ", 1)[1].split("; stderr_sha256=", 1)[0]
                self.assertEqual(detail, expected)
                self.assertLessEqual(len(detail.encode()), 256)
                self.assertIn(hashlib.sha256(raw.encode()).hexdigest(), str(raised.exception))

    def test_exact_base_specific_labels_precede_wrapped_generic_refusal(self):
        labels = (
            "unsafe entry in exact-base spool root",
            "source checkout changed while creating exact-base pack",
            "source checkout changed while reusing exact-base pack",
            "registered source has too many dirty paths to snapshot",
            "registered source dirty snapshot exceeds its byte bound",
            "exact-base spool has no quota for another bounded pack",
            "exact-base pack creation failed",
        )
        for label in labels:
            for prefix in ("", "remote capability refused: AiLinkError: "):
                raw = (prefix + label + ": /private/path").encode()
                with self.subTest(label=label, prefix=prefix):
                    with self.assertRaises(ConflictError) as raised:
                        self.engine()._raise_base_boundary_failure("source export", 65, raw)
                    self.assertEqual(str(raised.exception),
                        "the exact-base source export semantically refused the signed transfer; "
                        f"host exact-base, exit 65, stderr: {label}; "
                        f"stderr_sha256={hashlib.sha256(raw).hexdigest()}")

    def test_terminal_delegated_task_retains_only_cleanup_capability(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:terminal-cleanup",
        ).task
        terminal = engine.cancel(prepared.task_id, reason="owner cancelled before import")
        self.assertEqual(terminal.status, "cancelled")
        cleanup = expected_operands(terminal, engine.registry, "base-spool-cleanup")
        self.assertEqual(cleanup[1], terminal.task_id)
        with self.assertRaises(AiLinkError):
            expected_operands(terminal, engine.registry, "export-base")

    def test_claude_delegation_recovers_the_target_preflight_race(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
        ).task
        self.target_preflight(engine, prepared)
        self.assertEqual(engine.task(prepared.task_id).status, "awaiting_approval")
        delegated = engine.delegate_authorize_when_ready(
            prepared.task_id,
            prepared.packet_sha256,
            request_id="delegate:test-race",
        )
        self.assertEqual(delegated.status, "awaiting_approval")
        state = engine.finalize_preauthorized(prepared.task_id)
        self.assertEqual(state.status, "queued")
        self.assertEqual(state.approval["channel"], "preauthorized")

    def test_delegated_authorization_refuses_any_other_execution_shape(self):
        engine = self.engine()
        prepared = self.submit(
            engine,
            mode="review",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
        ).task
        with self.assertRaisesRegex(ConflictError, r"delegated authorization is limited to the fixed .* implementation contract"):
            engine.delegate_authorize_when_ready(
                prepared.task_id,
                prepared.packet_sha256,
                request_id="delegate:wrong-shape",
            )

    def test_submit_is_accepted_while_the_lane_is_busy(self):
        engine = self.engine()
        first = self.claimed(engine)
        self.assertEqual(first.status, "claimed")
        # A busy lane must not stop the owner from queueing more work.
        second = self.approved(engine, prompt="Second task while the first runs.")
        self.assertEqual(second.task.status, "queued")
        self.assertEqual(second.position, 1)

    def test_a_full_session_lane_defers_the_claim_without_disturbing_anything(self):
        engine = self.engine(real_gate=True)
        capacity = PROFILE.lane(COORDINATOR_CLAUDE)["concurrency"]
        claimed_ids = []
        for index in range(capacity):
            claimed = self.claimed(engine, prompt=f"Update report section {index}.")
            self.assertIsNotNone(claimed, f"slot {index + 1} of {capacity} should be claimable")
            claimed_ids.append(claimed.task_id)
        approved = self.approved(engine, prompt="Sort the second report.")
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE))
        self.assertEqual(engine.task(approved.task.task_id).status, "queued")
        for task_id in claimed_ids:
            self.assertEqual(engine.task(task_id).status, "claimed")

    def test_the_lane_capacity_gate_explains_itself(self):
        gate = LaneCapacityGate(COORDINATOR_CLAUDE, 8, 8, FakeGate(True, "host ok"))
        decision = gate.check()
        self.assertFalse(decision.ok)
        self.assertIn("stays queued", decision.detail)
        self.assertIn("no live session is disturbed", decision.detail)

    def test_mac_codex_has_no_task_count_cap_but_resources_and_drain_still_gate(self):
        self.assertTrue(LaneCapacityGate(MAC_CODEX, 1, 1000, FakeGate(True, "ok")).check().ok)
        self.assertFalse(LaneCapacityGate(MAC_CODEX, 1, 1000, FakeGate(False, "RAM")).check().ok)
        self.assertFalse(LaneCapacityGate(MAC_CODEX, 0, 0, FakeGate(True, "ok")).check().ok)
        self.assertFalse(LaneCapacityGate(LINUX_CODEX, 1, 1, FakeGate(True, "ok")).check().ok)

    def test_a_failing_host_gate_leaves_the_task_queued(self):
        engine = self.engine(gate=FakeGate(False, "not enough RAM"))
        approved = self.approved(engine)
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE))
        self.assertEqual(engine.task(approved.task.task_id).status, "queued")

    def test_priority_then_arrival_order_decides_the_queue(self):
        engine = self.engine()
        normal = self.submit(engine, prompt="Sort the normal report.").task
        urgent = self.submit(engine, prompt="Sort the urgent report.").task
        engine.approve(normal.task_id, normal.packet_sha256, priority=5)
        engine.approve(urgent.task_id, urgent.packet_sha256, priority=1)
        order = [state.task_id for state in engine.queue(COORDINATOR_CLAUDE)[COORDINATOR_CLAUDE]]
        self.assertEqual(order, [urgent.task_id, normal.task_id])

    def test_a_dedupe_key_returns_the_existing_task(self):
        engine = self.engine()
        first = self.submit(engine, dedupe_key="nightly-report-fix")
        again = self.submit(engine, dedupe_key="nightly-report-fix")
        self.assertTrue(first.created)
        self.assertFalse(again.created)
        self.assertEqual(first.task.task_id, again.task.task_id)

    def test_a_dedupe_key_is_reusable_once_the_task_is_terminal(self):
        engine = self.engine()
        first = self.submit(engine, dedupe_key="same-key")
        engine.cancel(first.task.task_id, "no longer needed")
        again = self.submit(engine, dedupe_key="same-key")
        self.assertTrue(again.created)
        self.assertNotEqual(first.task.task_id, again.task.task_id)


class LeaseRecoveryTests(TempCase):
    def test_legacy_compatibility_recomputes_hash_and_binds_task_and_sequence(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                claimed.task_id,
                {
                    "lease_id": claimed.lease["lease_id"],
                    "executor": "live",
                    "attempt": claimed.attempt,
                    "plan_sha256": "d" * 64,
                },
                "compat-hash:start",
            )
            txn.append(
                "question_raised",
                claimed.task_id,
                {
                    "question_id": "q-0123456789abcdef",
                    "text": "Owner decision?",
                    "asked_by": "claude",
                    "kind": "clarification",
                },
                "compat-hash:question",
            )
        waiting = engine.task(claimed.task_id)
        payload = {
            "lease_id": waiting.lease_recovery["lease_id"],
            "observed_at": "2026-08-21T23:00:00Z",
            "reason": "synthetic old expiry",
            "attempt": waiting.attempt,
        }
        unsigned = {
            "schema_version": 2,
            "seq": 9999,
            "event": "lease_expired",
            "event_id": "evt-0123456789abcdef",
            "recorded_at": "2026-08-21T23:00:00Z",
            "task_id": waiting.task_id,
            "idempotency_key": "compat-hash:lease-expired",
            "previous_record_sha256": "0" * 64,
            "payload": payload,
        }

        # An allowlisted signature does not admit a record whose body differs.
        forged = {**unsigned, "record_sha256": "e" * 64}
        with patch(
            "fleet_marshal.state.LEGACY_WAITING_COMPAT_RECORDS",
            {"e" * 64: (waiting.task_id, unsigned["seq"])},
        ), self.assertRaisesRegex(AiLinkError, "illegal transition"):
            apply_event({waiting.task_id: copy.deepcopy(waiting)}, forged)

        signature = hash_object(unsigned)
        mutated = {**unsigned, "record_sha256": signature, "payload": dict(payload)}
        mutated["payload"]["lease_id"] = "f" * 64
        with patch(
            "fleet_marshal.state.LEGACY_WAITING_COMPAT_RECORDS",
            {signature: (waiting.task_id, unsigned["seq"])},
        ), self.assertRaisesRegex(AiLinkError, "illegal transition"):
            apply_event({waiting.task_id: copy.deepcopy(waiting)}, mutated)

    def test_current_emitters_do_not_write_old_waiting_or_queued_shapes(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.assertEqual(
            engine.execute(claimed.task_id, self.coordinator_executor()).status, "running"
        )
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "question_raised",
                claimed.task_id,
                {
                    "question_id": "q-0123456789abcdef",
                    "text": "Owner decision?",
                    "asked_by": "claude",
                    "kind": "clarification",
                },
                "producer-fence:question",
            )
        waiting = engine.task(claimed.task_id)
        self.assertIsNone(waiting.lease)
        records_before_reap = len(engine.ledger.read_verified())
        self.assertEqual(engine.reap(), [])
        self.assertEqual(len(engine.ledger.read_verified()), records_before_reap)

        engine.answer(claimed.task_id, "q-0123456789abcdef", "Continue exactly.")
        self.assertEqual(engine.task(claimed.task_id).status, "queued")
        records_before_drive = len(engine.ledger.read_verified())
        with self.assertRaises(AiLinkError):
            engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(len(engine.ledger.read_verified()), records_before_drive)
        self.assertEqual(engine.task(claimed.task_id).status, "queued")

    def test_allowlisted_detached_provider_requestion_preserves_recovery_and_composes(self):
        def append_sequence(engine, claimed):
            with engine.ledger.transaction(True) as txn:
                txn.append(
                    "execution_started",
                    claimed.task_id,
                    {
                        "lease_id": claimed.lease["lease_id"],
                        "executor": "live",
                        "attempt": claimed.attempt,
                        "plan_sha256": "c" * 64,
                    },
                    "requestion:start",
                )
                txn.append(
                    "question_raised",
                    claimed.task_id,
                    {
                        "question_id": "q-0123456789abcdef",
                        "text": "First owner decision?",
                        "asked_by": "codex",
                        "kind": "clarification",
                    },
                    "requestion:first",
                )
                txn.append(
                    "answer_provided",
                    claimed.task_id,
                    {
                        "question_id": "q-0123456789abcdef",
                        "text": "Continue within the exact packet.",
                        "answered_by": "owner",
                    },
                    "requestion:answer",
                )

        legacy_time = "2026-08-21T23:00:00Z"
        with patch("fleet_marshal.ledger.now_iso", return_value=legacy_time), patch(
            "fleet_marshal.state._legacy_waiting_compatibility", return_value=True
        ):
            legacy = self.engine()
            legacy_claim = self.claimed(legacy)
            append_sequence(legacy, legacy_claim)
            recovery_before = dict(legacy.task(legacy_claim.task_id).lease_recovery)
            with legacy.ledger.transaction(True) as txn:
                txn.append(
                    "question_raised",
                    legacy_claim.task_id,
                    {
                        "question_id": "q-fedcba9876543210",
                        "text": "Second historical owner decision?",
                        "asked_by": "codex",
                        "kind": "clarification",
                    },
                    "requestion:legacy-second",
                )
            requestioned = legacy.task(legacy_claim.task_id)
            self.assertEqual(requestioned.status, "waiting")
            self.assertEqual(requestioned.lease_recovery, recovery_before)
            self.assertEqual(requestioned.attempt, legacy_claim.attempt)
            with legacy.ledger.transaction(True) as txn:
                txn.append(
                    "lease_expired",
                    legacy_claim.task_id,
                    {
                        "lease_id": recovery_before["lease_id"],
                        "observed_at": legacy_time,
                        "reason": "old scheduler stopped renewing",
                        "attempt": recovery_before["attempt"],
                    },
                    "requestion:legacy-lease-expired",
                )
            self.assertEqual(legacy.task(legacy_claim.task_id).status, "queued")
            self.assertEqual(
                legacy.task(legacy_claim.task_id).lease_recovery["lease_id"],
                recovery_before["lease_id"],
            )

        # Even a newly appended record under a backwards/pre-cutoff clock is
        # refused unless its verified record hash is in the immutable allowlist.
        current_time = "2026-08-21T23:30:00Z"
        with patch("fleet_marshal.ledger.now_iso", return_value=current_time), patch(
            "fleet_marshal.state._legacy_waiting_compatibility",
            side_effect=lambda state, record: record["task_id"] == legacy_claim.task_id,
        ):
            current = self.engine()
            current_claim = self.claimed(current)
            append_sequence(current, current_claim)
            with self.assertRaisesRegex(AiLinkError, "illegal transition"):
                with current.ledger.transaction(True) as txn:
                    txn.append(
                        "question_raised",
                        current_claim.task_id,
                        {
                            "question_id": "q-fedcba9876543210",
                            "text": "A current queued task must be reclaimed first.",
                            "asked_by": "codex",
                            "kind": "clarification",
                        },
                        "requestion:current-second",
                    )
            self.assertEqual(current.task(current_claim.task_id).status, "queued")

    def test_allowlisted_waiting_lease_expiry_replays_but_current_bypass_is_refused(self):
        legacy_time = "2026-08-21T23:00:00Z"
        moment = dt.datetime(2026, 8, 21, 23, 0, tzinfo=dt.timezone.utc)
        with patch("fleet_marshal.ledger.now_iso", return_value=legacy_time), patch(
            "fleet_marshal.state._legacy_waiting_compatibility", return_value=True
        ):
            engine = self.engine(clock=lambda: moment)
            claimed = self.claimed(engine)
            with engine.ledger.transaction(True) as txn:
                txn.append(
                    "execution_started",
                    claimed.task_id,
                    {
                        "lease_id": claimed.lease["lease_id"],
                        "executor": "live",
                        "attempt": claimed.attempt,
                        "plan_sha256": "d" * 64,
                    },
                    "legacy:start",
                )
                txn.append(
                    "question_raised",
                    claimed.task_id,
                    {
                        "question_id": "q-0123456789abcdef",
                        "text": "Preserve the historical provider work?",
                        "asked_by": "codex",
                        "kind": "clarification",
                    },
                    "legacy:question",
                )
                txn.append(
                    "lease_expired",
                    claimed.task_id,
                    {
                        "lease_id": claimed.lease["lease_id"],
                        "observed_at": legacy_time,
                        "reason": "legacy scheduler stopped renewing",
                        "attempt": claimed.attempt,
                    },
                    "legacy:lease-expired",
                )
            replayed = engine.task(claimed.task_id)
            self.assertEqual(replayed.status, "queued")
            self.assertEqual(
                replayed.lease_recovery["lease_id"], claimed.lease["lease_id"]
            )
            self.assertEqual(
                engine.claim(COORDINATOR_CLAUDE, task_id=claimed.task_id).attempt,
                claimed.attempt,
            )

        with patch("fleet_marshal.ledger.now_iso", return_value="2026-08-21T23:30:00Z"), patch(
            "fleet_marshal.state._legacy_waiting_compatibility",
            side_effect=lambda state, record: record["task_id"] == claimed.task_id,
        ):
            current = self.engine()
            current_claim = self.claimed(current)
            with current.ledger.transaction(True) as txn:
                txn.append(
                    "execution_started",
                    current_claim.task_id,
                    {
                        "lease_id": current_claim.lease["lease_id"],
                        "executor": "live",
                        "attempt": current_claim.attempt,
                        "plan_sha256": "e" * 64,
                    },
                    "current:start",
                )
                txn.append(
                    "question_raised",
                    current_claim.task_id,
                    {
                        "question_id": "q-fedcba9876543210",
                        "text": "Current owner decision remains authoritative.",
                        "asked_by": "codex",
                        "kind": "clarification",
                    },
                    "current:question",
                )
            with self.assertRaisesRegex(AiLinkError, "illegal transition"):
                with current.ledger.transaction(True) as txn:
                    txn.append(
                        "lease_expired",
                        current_claim.task_id,
                        {
                            "lease_id": current_claim.lease["lease_id"],
                            "observed_at": "2026-08-22T01:00:00Z",
                            "reason": "must not bypass a current owner question",
                            "attempt": current_claim.attempt,
                        },
                        "current:lease-expired",
                    )
            self.assertEqual(current.task(current_claim.task_id).status, "waiting")

    def test_a_lost_heartbeat_fences_the_result_instead_of_completing(self):
        class SlowExecutor:
            # The ledger contract intentionally accepts only production
            # executor classes.  This wrapper remains a live executor; it
            # merely slows the delegated command enough for the heartbeat
            # thread to exercise the failure path deterministically.
            name = "live"

            def run(self, command):
                time.sleep(0.04)
                return self.delegate.run(command)

            def __init__(self, delegate):
                self.delegate = delegate

        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)

        def unavailable(_task_id, *, generation):
            raise UnavailableError("broker reply was lost")

        engine._renew_lease = unavailable  # type: ignore[method-assign]
        with patch.dict("os.environ", {"AI_LINK_HEARTBEAT_SECONDS": "0.01"}):
            with self.assertRaises(ConflictError) as raised:
                engine.execute(claimed.task_id, SlowExecutor(self.coordinator_executor()))
        self.assertIn("lost its heartbeat", str(raised.exception))
        self.assertEqual(engine.task(claimed.task_id).status, "running")
        self.assertEqual(engine.task(claimed.task_id).results, {})

    def test_delayed_heartbeat_cannot_fence_next_poll_of_same_lease(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        entered, release = threading.Event(), threading.Event()
        old_workers = []
        generations = []
        join = threading.Thread.join

        def delayed(task_id, *, generation):
            old_workers.append(threading.current_thread())
            generations.append(generation)
            entered.set()
            release.wait(5)
            raise UnavailableError("late reply from old poll")

        def first_poll(*args):
            self.assertTrue(entered.wait(2))

        def next_poll(state, *args):
            release.set()
            join(old_workers[0], 2)
            self.assertFalse(old_workers[0].is_alive())
            engine._validate_execution_state(state)
            with self.assertRaisesRegex(ConflictError, "execution changed"):
                engine._renew_lease(state.task_id, generation=generations[0])

        with patch.dict("os.environ", {"AI_LINK_HEARTBEAT_SECONDS": "0.001"}), \
                patch.object(engine, "_renew_lease", side_effect=delayed), \
                patch.object(engine, "_drive", side_effect=first_poll), \
                patch.object(threading.Thread, "join", return_value=None):
            engine.execute(claimed.task_id, self.coordinator_executor())
        with patch.object(engine, "_drive", side_effect=next_poll):
            engine.execute(claimed.task_id, self.coordinator_executor())

    def test_an_invalid_heartbeat_interval_is_refused(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        for value in ("0", "-1", "not-a-number"):
            with patch.dict("os.environ", {"AI_LINK_HEARTBEAT_SECONDS": value}):
                with self.assertRaises(AiLinkError):
                    engine.execute(claimed.task_id, self.coordinator_executor())
    def test_a_stale_executor_cannot_write_under_a_reclaimed_lease(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        old = self.engine(clock=lambda: moment, executor_id="owner-a")
        claimed = self.claimed(old, max_attempts=3)
        self.assertEqual(old.execute(claimed.task_id, self.coordinator_executor()).status, "running")

        later_time = moment + dt.timedelta(hours=2)
        new = self.engine(clock=lambda: later_time, executor_id="owner-b")
        new.reap()
        reclaimed = new.claim(COORDINATOR_CLAUDE)
        self.assertEqual(reclaimed.lease["lease_owner"], "owner-b")

        with self.assertRaises(AiLinkError) as raised:
            old.execute(claimed.task_id, self.coordinator_executor())
        self.assertIn("fenced to executor owner-b", str(raised.exception))

    def test_an_expired_lease_returns_the_task_to_its_queue(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: moment)
        claimed = self.claimed(engine)
        self.assertEqual(claimed.status, "claimed")

        later = self.engine(clock=lambda: moment + dt.timedelta(hours=2))
        recovered = later.reap()
        self.assertEqual(recovered, [claimed.task_id])
        state = later.task(claimed.task_id)
        self.assertEqual(state.status, "queued")
        self.assertIsNone(state.lease)

        reclaimed = later.claim(COORDINATOR_CLAUDE)
        self.assertEqual(reclaimed.status, "claimed")
        self.assertEqual(reclaimed.attempt, 1)
        self.assertNotEqual(reclaimed.lease["lease_id"], claimed.lease["lease_id"])
        self.assertIsNone(reclaimed.lease_recovery)

    def test_a_reclaimed_lease_keeps_the_detached_provider_session(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        first = self.engine(clock=lambda: moment, executor_id="scheduler-a")
        claimed = self.claimed(first, max_attempts=3)
        outcome = first.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(outcome.status, "running")
        state = first.task(claimed.task_id)
        self.assertTrue(state.prompt_delivered)
        session_id = state.session["session_id"]

        later = self.engine(
            clock=lambda: moment + dt.timedelta(hours=2), executor_id="scheduler-b"
        )
        later.reap()
        reclaimed = later.claim(COORDINATOR_CLAUDE)
        self.assertEqual(reclaimed.session["session_id"], session_id)
        self.assertTrue(reclaimed.prompt_delivered)

    def test_lease_recovery_does_not_open_a_new_target_preflight_attempt(self):
        """One-shot tick death must adopt the live attempt, not preflight N+1."""
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        first = self.engine(clock=lambda: moment, executor_id="scheduler-a")
        claimed = self.claimed(
            first,
            mode="review",
            prompt="Review the change.",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
        )
        self.assertEqual(claimed.lane, MAC_CODEX)
        self.assertEqual(claimed.attempt, 1)
        self.assertEqual(claimed.target_preflight["attempt"], 1)
        with first.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                claimed.task_id,
                {
                    "lease_id": claimed.lease["lease_id"],
                    "executor": "live",
                    "attempt": 1,
                    "plan_sha256": "c" * 64,
                },
                "test:start",
            )
            txn.append(
                "session_started",
                claimed.task_id,
                {
                    "adapter": "heavy-codex",
                    "session_id": claimed.task_id,
                    "workdir": "demo",
                    "plan_sha256": "c" * 64,
                    "executor": "live",
                },
                "test:session",
            )

        later = self.engine(
            clock=lambda: moment + dt.timedelta(hours=2), executor_id="scheduler-b"
        )
        later.reap()
        recovered = later.task(claimed.task_id)
        self.assertEqual(recovered.status, "queued")
        self.assertIsNotNone(recovered.lease_recovery)
        self.assertEqual(later.preflightable(MAC_CODEX), [])
        with self.assertRaises(UsageError):
            later.target_preflight(claimed.task_id, FakeExecutor())
        reclaimed = later.claim(MAC_CODEX)
        self.assertEqual(reclaimed.status, "claimed")
        self.assertEqual(reclaimed.attempt, 1)
        self.assertEqual(reclaimed.session["session_id"], claimed.task_id)
        self.assertEqual(reclaimed.target_preflight["attempt"], 1)
        self.assertIsNone(reclaimed.failure)

    def test_a_live_lease_is_never_reaped(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: moment)
        claimed = self.claimed(engine)
        self.assertEqual(engine.reap(), [])
        self.assertEqual(engine.task(claimed.task_id).status, "claimed")

    def test_a_scheduler_crash_does_not_spend_the_last_provider_attempt(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: moment)
        claimed = self.claimed(engine, max_attempts=1)
        later = self.engine(clock=lambda: moment + dt.timedelta(hours=2))
        later.reap()
        state = later.task(claimed.task_id)
        self.assertEqual(state.status, "queued")
        reclaimed = later.claim(COORDINATOR_CLAUDE)
        self.assertEqual(reclaimed.attempt, 1)
        self.assertEqual(reclaimed.max_attempts, 1)


class RetryTests(TempCase):
    def failed_task(self, engine):
        claimed = self.claimed(engine, max_attempts=3)
        self.write_result_file(claimed, status="failed", commit=None)
        engine.execute(claimed.task_id, self.coordinator_executor())
        from .test_terminal_cleanup import TerminalCleanupTests
        failed = engine.task(claimed.task_id)
        engine._finish_terminal_cleanup(failed, failed.terminal_cleanup,
            CommandOutcome(0, TerminalCleanupTests._receipt(failed), b""))
        return engine.task(claimed.task_id)

    def test_an_owner_retry_requeues_within_the_budget(self):
        engine = self.engine()
        failed = self.failed_task(engine)
        self.assertEqual(failed.status, "failed")
        self.assertEqual(failed.terminal_cleanup['attempt'], 1)
        outcome = engine.retry(failed.task_id, "transient worker error")
        self.assertEqual(outcome.task.status, "queued")
        self.assertEqual(outcome.position, 1)
        self.assertIsNone(outcome.task.terminal_cleanup)
        reclaimed = engine.claim(COORDINATOR_CLAUDE)
        self.assertEqual(reclaimed.attempt, 2)

    def test_local_retries_requeue_after_repeated_failures_before_claim(self):
        engine = self.engine()
        task = self.approved(engine).task
        for retry in range(3):
            with engine.ledger.transaction(True) as txn:
                txn.append("task_failed", task.task_id, {
                    "reason": "pre-claim refusal", "stage": "target_preflight",
                    "exit_code": None, "result_id": None, "attempt": 0,
                }, f"fixture:failed:{retry}")
            engine.retry(task.task_id, "retry after refusal")
            replayed = self.engine().task(task.task_id)
            self.assertEqual(replayed.status, "queued")
            self.assertEqual(replayed.attempt, 0)
            self.assertEqual(replayed.retry_count, retry + 1)

    def test_a_retry_beyond_the_budget_is_refused(self):
        engine = self.engine()
        claimed = self.claimed(engine, max_attempts=1)
        self.write_result_file(claimed, status="failed", commit=None)
        engine.execute(claimed.task_id, self.coordinator_executor())
        with self.assertRaises(UsageError) as raised:
            engine.retry(claimed.task_id, "again")
        self.assertIn("attempt budget", str(raised.exception))

    def test_only_a_failed_task_can_be_retried(self):
        engine = self.engine()
        approved = self.approved(engine)
        with self.assertRaises(UsageError):
            engine.retry(approved.task.task_id, "why not")

    def test_a_previous_attempt_result_survives_a_retry(self):
        engine = self.engine()
        failed = self.failed_task(engine)
        first_result = engine.load_result(failed.task_id)
        engine.retry(failed.task_id, "retrying")
        claimed = engine.claim(COORDINATOR_CLAUDE)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        state = engine.task(claimed.task_id)
        self.assertEqual(state.status, "completed")
        self.assertEqual(len(state.results), 2)
        self.assertEqual(state.terminal_cleanup['attempt'], 2)
        # The earlier diagnostics are still readable and still verify.
        self.assertEqual(engine.load_result(failed.task_id, attempt=1)["final"], first_result["final"])


class CancelTests(TempCase):
    def test_owner_answer_racing_with_cancel_is_refused_without_replay_damage(self):
        engine = self.engine()
        task = self.claimed(engine)
        self.assertEqual(engine.execute(task.task_id, self.coordinator_executor()).status, "running")
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "question_raised",
                task.task_id,
                {
                    "question_id": "q-0123456789abcdef",
                    "text": "Owner decision?",
                    "asked_by": "claude",
                    "kind": "clarification",
                },
                "cancel-answer-race:question",
            )
        engine.cancel(task.task_id, "owner cancellation wins")
        before = engine.ledger.read_verified()
        with self.assertRaisesRegex(UsageError, "no open question"):
            engine.answer(task.task_id, "q-0123456789abcdef", "Too late")
        after = engine.ledger.read_verified()
        self.assertEqual(after, before)
        cold = project(after)
        self.assertEqual(cold[task.task_id].status, "cancelling")
        self.assertEqual(cold[task.task_id].open_questions(), [])

        forged_answer = {
            "seq": after[-1]["seq"] + 1,
            "event": "answer_provided",
            "task_id": task.task_id,
            "recorded_at": "2026-08-22T08:00:00Z",
            "idempotency_key": "cancel-answer-race:forged-answer",
            "payload": {
                "question_id": "q-0123456789abcdef",
                "text": "Too late",
                "answered_by": "owner",
            },
        }
        replay = {task.task_id: copy.deepcopy(cold[task.task_id])}
        with self.assertRaisesRegex(
            AiLinkError,
            r"illegal transition: answer_provided is not allowed from cancelling",
        ):
            apply_event(replay, forged_answer)
        self.assertEqual(replay[task.task_id].status, "cancelling")

        reconciled = engine.reconcile_cancel(
            task.task_id,
            FakeExecutor(
                responses={"cancel-task": CommandOutcome(0, b'{"state":"cancelled"}')}
            ),
        )
        self.assertEqual(reconciled.status, "cancelled")
        self.assertEqual(
            project(engine.ledger.read_verified())[task.task_id].status, "cancelled"
        )

    def test_running_coordinator_session_is_cancelled_through_exact_boundary(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.assertEqual(engine.execute(claimed.task_id, self.coordinator_executor()).status, "running")
        session_id = engine.task(claimed.task_id).session["session_id"]
        engine.cancel(claimed.task_id, "owner stopped it")
        executor = FakeExecutor(
            responses={"cancel-task": CommandOutcome(0, b'{"state":"cancelled"}')}
        )
        outcome = engine.reconcile_cancel(claimed.task_id, executor)
        self.assertEqual(outcome.status, "cancelled")
        command = next(call for call in executor.calls if call.purpose == "cancel-task")
        self.assertEqual(command.argv[-2:], (claimed.task_id, session_id))
        self.assertEqual(engine.task(claimed.task_id).cancellation["remote_state"], "cancelled")

    def test_cancel_transport_failure_stays_durable_and_retryable(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.assertEqual(engine.execute(claimed.task_id, self.coordinator_executor()).status, "running")
        engine.cancel(claimed.task_id, "owner stopped it")
        unavailable = FakeExecutor(
            responses={"cancel-task": CommandOutcome(69, b"", b"unreachable")}
        )
        self.assertEqual(engine.reconcile_cancel(claimed.task_id, unavailable).status, "cancelling")
        self.assertEqual(engine.task(claimed.task_id).status, "cancelling")
        done = FakeExecutor(
            responses={"cancel-task": CommandOutcome(0, b'{"state":"cancelled"}')}
        )
        self.assertEqual(engine.reconcile_cancel(claimed.task_id, done).status, "cancelled")

    def test_cancel_works_from_every_active_state(self):
        engine = self.engine()
        prepared = self.submit(engine, prompt="Update the draft report.").task
        engine.cancel(prepared.task_id, "changed my mind")
        self.assertEqual(engine.task(prepared.task_id).status, "cancelled")

        queued = self.approved(engine, prompt="Update the queued report.").task
        engine.cancel(queued.task_id, "changed my mind")
        self.assertEqual(engine.task(queued.task_id).status, "cancelled")

        claimed = self.claimed(engine, prompt="Update the claimed report.")
        engine.cancel(claimed.task_id, "changed my mind")
        self.assertEqual(engine.task(claimed.task_id).status, "cancelling")
        # Terminal only after the exact AI-Link-owned coordinator session is gone. This
        # claimed task never started one, so absence is authoritative.
        reconciled = engine.reconcile_cancel(claimed.task_id)
        self.assertEqual(reconciled.status, "cancelled")
        self.assertEqual(engine.task(claimed.task_id).status, "cancelled")

    def test_a_terminal_task_cannot_be_cancelled_again(self):
        engine = self.engine()
        state = self.submit(engine).task
        engine.cancel(state.task_id, "first")
        with self.assertRaises(UsageError):
            engine.cancel(state.task_id, "second")


class HostGateTests(TempCase):
    def test_low_disk_fails_closed_without_deleting_cas(self):
        proc = self.root / "proc-disk"
        proc.mkdir()
        (proc / "meminfo").write_text(
            "MemAvailable:     3000000 kB\nSwapFree: 2000000 kB\n", encoding="utf-8"
        )
        (proc / "loadavg").write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
        tiny = SimpleNamespace(
            f_bavail=100, f_frsize=4096, f_blocks=1000
        )
        with patch("fleet_marshal.gates.os.statvfs", return_value=tiny):
            decision = CoordinatorHostGate(proc, disk=self.root).check()
        self.assertFalse(decision.ok)
        self.assertIn("disk reserve", decision.detail)

    def test_the_host_gate_reads_only_and_refuses_a_starved_host(self):
        proc = self.root / "proc"
        proc.mkdir()
        (proc / "meminfo").write_text(
            "MemAvailable:     100000 kB\nSwapTotal: 2097148 kB\nSwapFree: 2097148 kB\n",
            encoding="utf-8",
        )
        (proc / "loadavg").write_text("0.10 0.20 0.30 1/200 1\n", encoding="utf-8")
        roomy_disk = SimpleNamespace(f_bavail=2_000_000, f_frsize=4096, f_blocks=4_000_000)
        with patch("fleet_marshal.gates.os.statvfs", return_value=roomy_disk):
            decision = CoordinatorHostGate(proc).check()
            self.assertFalse(decision.ok)
            self.assertIn("available RAM", decision.detail)

            (proc / "meminfo").write_text(
                "MemAvailable:    4000000 kB\nSwapTotal: 2097148 kB\nSwapFree: 2097148 kB\n",
                encoding="utf-8",
            )
            self.assertTrue(CoordinatorHostGate(proc).check().ok)

            (proc / "loadavg").write_text("9.00 0.20 0.30 1/200 1\n", encoding="utf-8")
            decision = CoordinatorHostGate(proc).check()
            self.assertFalse(decision.ok)
            self.assertIn("load", decision.detail)

    def test_an_unreadable_host_fails_closed(self):
        self.assertFalse(CoordinatorHostGate(self.root / "missing").check().ok)


class DelegationTests(TempCase):
    def test_a_delegated_task_records_its_parent_and_depth(self):
        engine = self.engine()
        parent = self.approved(engine).task
        child = self.submit(
            engine,
            mode="review",
            prompt="Review the parent's change.",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=COORDINATOR,
            parent_task_id=parent.task_id,
        ).task
        self.assertEqual(child.packet["parent_task_id"], parent.task_id)
        self.assertEqual(child.packet["delegation_depth"], 1)

    def test_delegation_depth_is_bounded(self):
        engine = self.engine()
        current = self.submit(engine, prompt="Update the parent report.").task
        for depth in range(1, 9):
            current = self.submit(
                engine, prompt=f"Update report at level {depth}.", parent_task_id=current.task_id
            ).task
            self.assertEqual(current.packet["delegation_depth"], depth)
        with self.assertRaises(AiLinkError):
            self.submit(engine, prompt="Update report at the next level.", parent_task_id=current.task_id)

    def test_an_unknown_parent_is_refused(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError):
            self.submit(
                engine,
                prompt="Update the missing parent report.",
                parent_task_id="task-00000000-0000-4000-8000-000000000000",
            )


class SubmitValidationTests(TempCase):
    def test_an_unregistered_repository_is_refused(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError):
            self.submit(engine, repo="not-registered")

    def test_an_unregistered_host_is_refused(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError) as raised:
            self.submit(engine, target_host="mars", lane=None)
        self.assertIn("mars", str(raised.exception))

    def test_scope_entries_must_be_repository_relative(self):
        engine = self.engine()
        for entry in ("/etc/passwd", "../outside", "~/secret", "src/../../escape"):
            with self.assertRaises(AiLinkError):
                self.submit(engine, scope=[entry])

    def test_a_failing_preflight_writes_nothing_at_all(self):
        engine = self.engine(git=self.fake_git(commits=set()))
        with self.assertRaises(AiLinkError):
            self.submit(engine, base_sha=BASE_SHA)
        self.assertEqual(engine.ledger.digest()["records"], 0)


if __name__ == "__main__":
    unittest.main()
