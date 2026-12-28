"""Ledger integrity, the state machine, idempotence and concurrent writers."""

from __future__ import annotations

import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fleet_marshal.delegation import COORDINATOR_CLAUDE
from fleet_marshal.errors import AiLinkError, MarshalError
from fleet_marshal.events import EVENT_SPECS, STATES, TERMINAL_STATES
from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.state import project
from fleet_marshal.util import canonical_json, hash_object

from .harness import BASE_SHA, TempCase


def read_records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def rewrite(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(canonical_json(record).decode() + "\n" for record in records), encoding="utf-8"
    )
    os.chmod(path, 0o600)


def reseal(records: list[dict]) -> list[dict]:
    """Recompute the whole chain, as a determined attacker with write access would."""
    previous = "0" * 64
    sealed = []
    for index, record in enumerate(records, 1):
        unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
        unsigned["seq"] = index
        unsigned["previous_record_sha256"] = previous
        signed = {**unsigned, "record_sha256": hash_object(unsigned)}
        previous = signed["record_sha256"]
        sealed.append(signed)
    return sealed


class TransitionTests(TempCase):
    def test_refusal_type_name_survives_the_package_rename(self):
        self.assertIs(MarshalError, AiLinkError)
        self.assertEqual(type(MarshalError("refused")).__name__, "AiLinkError")

    def test_every_state_is_reachable_and_terminals_are_sinks(self):
        targets = {spec.target for spec in EVENT_SPECS.values() if spec.target}
        self.assertEqual(targets, set(STATES))
        for spec in EVENT_SPECS.values():
            if spec.sources is None:
                continue
            escaping = spec.sources & TERMINAL_STATES
            # Owner retry changes terminal state. Terminal cleanup and family
            # linkage/completion events are side-effect receipts and
            # deliberately leave terminal state a sink: completed/failed
            # descendants may receive an exact review/remediation child.
            # Accepting a result is a receipt on a finished task (7abf43f).
            # A Dot late-reply lookup re-reads a completed room and records
            # its request/finish receipts and the late reply it found (state.py
            # refuses run_result_recorded on completed non-Dot tasks).
            expected = (
                {"failed"} if spec.name in {"task_retry_requested", "remote_terminal_transfer_pending"}
                else {"completed", "failed"}
                if spec.name == "task_child_linked"
                else set(TERMINAL_STATES)
                if spec.name.startswith("terminal_cleanup_")
                or spec.name in {"task_child_completed", "result_accepted"}
                else {"completed"}
                if spec.name in {"dot_lookup_requested", "dot_lookup_finished", "run_result_recorded"}
                else set()
            )
            self.assertEqual(
                escaping, expected, f"{spec.name} may not run from a terminal state"
            )

    def test_approval_is_required_before_a_claim(self):
        engine = self.engine()
        outcome = self.submit(engine)
        # An unapproved task is not in any queue, so no claimant can reach it.
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id))
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE))
        self.assertEqual(engine.task(outcome.task.task_id).status, "prepared")

    def test_illegal_transitions_are_refused_at_write_time(self):
        engine = self.engine()
        state = self.submit(engine).task
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(AiLinkError) as raised:
                txn.append(
                    "task_completed",
                    state.task_id,
                    {
                        "result_id": "r-" + "0" * 8 + "-" + "0" * 16,
                        "result_sha": None,
                        "branch": None,
                        "diff_sha256": None,
                        "report_sha256": "0" * 64,
                        "exit_code": 0,
                        "memory_disclosure": "none",
                        "receipt_ids": [],
                    },
                    "bogus:1",
                )
        self.assertIn("illegal transition", str(raised.exception))

    def test_approval_replay_is_a_no_op_and_a_second_approval_is_illegal(self):
        engine = self.engine()
        state = self.submit(engine).task
        first = engine.approve(state.task_id, state.packet_sha256)
        self.assertEqual(first.task.status, "queued")
        # Replaying the same approval is idempotent, not a second approval.
        again = engine.approve(state.task_id, state.packet_sha256)
        self.assertEqual(again.task.status, "queued")
        approvals = [
            record
            for record in read_records(self.state_dir / "ledger.jsonl")
            if record["event"] == "task_approved"
        ]
        self.assertEqual(len(approvals), 1)

    def test_approval_must_match_the_exact_packet_hash(self):
        engine = self.engine()
        state = self.submit(engine).task
        with self.assertRaises(AiLinkError) as raised:
            engine.approve(state.task_id, "f" * 64)
        self.assertIn("does not match", str(raised.exception))
        self.assertEqual(engine.task(state.task_id).status, "prepared")

    def test_forged_approval_for_another_packet_fails_verification(self):
        engine = self.engine()
        first = self.submit(engine).task
        second = self.submit(engine, prompt="A different task entirely.").task
        ledger = self.state_dir / "ledger.jsonl"
        engine.approve(first.task_id, first.packet_sha256)
        records = read_records(ledger)
        # Point the recorded approval at the *other* task's id.
        for record in records:
            if record["event"] in ("approval_requested", "task_approved"):
                record["task_id"] = second.task_id
        rewrite(ledger, reseal(records))
        with self.assertRaises(AiLinkError) as raised:
            Ledger(Store(self.state_dir)).read_verified()
        self.assertIn("not bound to this task packet", str(raised.exception))


class LedgerIntegrityTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.engine_instance = self.engine()
        self.state = self.submit(self.engine_instance).task
        self.ledger_path = self.state_dir / "ledger.jsonl"

    def verify(self):
        return Ledger(Store(self.state_dir)).read_verified()

    def test_content_tampering_breaks_the_record_hash(self):
        data = self.ledger_path.read_bytes()
        self.ledger_path.write_bytes(data.replace(b"ordering bug", b"ordering fix", 1))
        with self.assertRaises(AiLinkError):
            self.verify()

    def test_truncated_final_record_fails_closed(self):
        self.ledger_path.write_bytes(self.ledger_path.read_bytes().rstrip(b"\n"))
        with self.assertRaises(AiLinkError):
            self.verify()

    def test_reordering_breaks_the_chain(self):
        self.engine_instance.approve(self.state.task_id, self.state.packet_sha256)
        records = read_records(self.ledger_path)
        records[0], records[1] = records[1], records[0]
        rewrite(self.ledger_path, records)
        with self.assertRaises(AiLinkError):
            self.verify()

    def test_dropping_a_record_and_resealing_still_fails_on_semantics(self):
        self.engine_instance.approve(self.state.task_id, self.state.packet_sha256)
        records = read_records(self.ledger_path)
        without_approval = [record for record in records if record["event"] != "task_approved"]
        rewrite(self.ledger_path, reseal(without_approval))
        with self.assertRaises(AiLinkError) as raised:
            self.verify()
        # The chain now hashes correctly; the state machine is what refuses.
        self.assertIn("illegal transition", str(raised.exception))

    def test_duplicate_idempotency_key_in_the_file_is_rejected(self):
        records = read_records(self.ledger_path)
        records.append(dict(records[0]))
        rewrite(self.ledger_path, reseal(records))
        with self.assertRaises(AiLinkError):
            self.verify()

    def test_wrong_permissions_and_symlinks_fail_closed(self):
        os.chmod(self.ledger_path, 0o644)
        with self.assertRaises(AiLinkError):
            self.verify()
        os.chmod(self.ledger_path, 0o600)
        self.assertTrue(self.verify())
        outside = self.root / "outside.jsonl"
        outside.write_text("", encoding="utf-8")
        self.ledger_path.unlink()
        self.ledger_path.symlink_to(outside)
        with self.assertRaises(AiLinkError):
            self.verify()

    def test_legacy_schema_one_ledger_is_refused_rather_than_migrated(self):
        record = {"schema_version": 1, "event": "task_created", "task": {}}
        self.ledger_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        os.chmod(self.ledger_path, 0o600)
        with self.assertRaises(AiLinkError) as raised:
            self.verify()
        self.assertIn("schema_version 1", str(raised.exception))

    def test_projection_never_reads_a_mutable_snapshot(self):
        records = self.verify()
        (self.state_dir / "cache.json").write_text(
            json.dumps({"status": "completed"}), encoding="utf-8"
        )
        projected = project(records)
        self.assertEqual(projected[self.state.task_id].status, "prepared")


class ConcurrencyTests(TempCase):
    def test_parallel_submits_produce_one_unbroken_chain(self):
        def submit(index: int) -> str:
            engine = self.engine()
            return self.submit(engine, prompt=f"Task number {index}.").task.task_id

        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(submit, range(24)))

        self.assertEqual(len(set(ids)), 24)
        records = Ledger(Store(self.state_dir)).read_verified()
        self.assertEqual(len(records), 24)
        self.assertEqual([record["seq"] for record in records], list(range(1, 25)))

    def test_only_one_claimant_wins_a_queued_task(self):
        engine = self.engine()
        approved = self.approved(engine)
        task_id = approved.task.task_id

        def claim(_index: int):
            try:
                claimed = self.engine().claim(COORDINATOR_CLAUDE, task_id=task_id)
            except AiLinkError:
                return None
            return claimed.status if claimed else None

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(claim, range(6)))

        self.assertEqual(sum(1 for outcome in outcomes if outcome == "claimed"), 1)
        claims = [
            record
            for record in Ledger(Store(self.state_dir)).read_verified()
            if record["event"] == "task_claimed"
        ]
        self.assertEqual(len(claims), 1)

    def test_a_second_executor_cannot_run_the_same_task_concurrently(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        store = Store(self.state_dir)
        with store.run_lock(claimed.task_id):
            with self.assertRaises(AiLinkError) as raised:
                with Store(self.state_dir).run_lock(claimed.task_id):
                    pass
        self.assertIn("already running", str(raised.exception))

    def test_the_run_lock_is_released_after_a_crash(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        store = Store(self.state_dir)
        with store.run_lock(claimed.task_id):
            pass
        # A crashed process releases its flock; the resume must be allowed.
        with Store(self.state_dir).run_lock(claimed.task_id):
            pass


class BoundedInputTests(TempCase):
    def test_shell_metacharacters_newlines_and_unicode_survive_verbatim(self):
        hostile = (
            "Fix `rm -rf /`; $(whoami) && echo 'pwn' | tee /etc/passwd\n"
            "second line with tabs\tand emoji 🙂 and Кириллица\n"
        )
        engine = self.engine()
        state = self.submit(engine, prompt=hostile).task
        self.assertEqual(state.packet["prompt"], hostile)
        stored = engine.task(state.task_id)
        self.assertEqual(stored.packet["prompt"], hostile)

    def test_nul_and_bidirectional_overrides_are_refused(self):
        engine = self.engine()
        for hostile in ("bad \x00 byte", "reverse ‮ drawrof", "bell \x07"):
            with self.assertRaises(AiLinkError):
                self.submit(engine, prompt=hostile)

    def test_oversized_prompt_is_refused(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError):
            self.submit(engine, prompt="x" * (512 * 1024 + 1))

    def test_secret_looking_fixtures_do_not_restore_the_removed_quarantine(self):
        engine = self.engine()
        for hostile in (
            "export GITHUB_TOKEN=" + "ghp_" + "a" * 36,
            "use postgres://user:hunter2@db.example.invalid/app",
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        ):
            outcome = self.submit(engine, prompt=hostile)
            self.assertEqual(outcome.task.status, "prepared")

    def test_base_sha_must_be_an_exact_hex_sha(self):
        engine = self.engine()
        for bad in ("abc", "HEAD", BASE_SHA + "z", "../../etc/passwd"):
            with self.assertRaises(AiLinkError):
                self.submit(engine, base_sha=bad)


if __name__ == "__main__":
    unittest.main()
