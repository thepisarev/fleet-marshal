"""One dedupe key, one live task — decided where it can actually be decided.

Two submissions racing with the same key each read "nothing queued" from their
own snapshot, so a client cannot resolve this no matter how carefully it looks
first. The authority resolves it inside the same transaction that records it.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fleet_marshal.broker import BrokerBackend, LocalLedgerBackend
from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.ledger import Ledger, Store

from .harness import TempCase
from .test_control_plane import load_controld


class LocalReservationTests(TempCase):
    def backend(self) -> LocalLedgerBackend:
        return LocalLedgerBackend(Ledger(Store(self.state_dir)))

    def test_a_second_submission_lands_on_the_first_task(self):
        engine = self.engine()
        first = self.submit(engine, dedupe_key="nightly-report-fix")
        again = self.submit(engine, dedupe_key="nightly-report-fix")
        self.assertTrue(first.created)
        self.assertFalse(again.created)
        self.assertEqual(first.task.task_id, again.task.task_id)

    def test_the_same_key_with_different_content_is_refused(self):
        """One key names one piece of work, or it names nothing useful."""
        engine = self.engine()
        self.submit(engine, dedupe_key="nightly", prompt="Fix the ordering bug.")
        with self.assertRaises(ConflictError) as raised:
            self.submit(engine, dedupe_key="nightly", prompt="Delete the database.")
        self.assertIn("different content", str(raised.exception))

    def test_a_terminal_task_frees_its_key(self):
        engine = self.engine()
        first = self.submit(engine, dedupe_key="same-key")
        engine.cancel(first.task.task_id, "no longer needed")
        again = self.submit(engine, dedupe_key="same-key")
        self.assertTrue(again.created)
        self.assertNotEqual(first.task.task_id, again.task.task_id)

    def test_a_refused_submission_does_not_keep_the_key(self):
        """A preflight that fails must not leave the key held by a ghost."""
        engine = self.engine(git=self.fake_git(commits=set()))
        with self.assertRaises(AiLinkError):
            self.submit(engine, dedupe_key="held", base_sha="c" * 40)
        working = self.engine()
        outcome = self.submit(working, dedupe_key="held")
        self.assertTrue(outcome.created)

    def test_concurrent_local_submissions_produce_one_task(self):
        engine = self.engine()

        def submit(_index: int):
            try:
                return self.submit(engine, dedupe_key="race").task.task_id
            except AiLinkError as error:  # pragma: no cover - reported below
                return f"error: {error}"

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(submit, range(4)))
        self.assertEqual(len(set(results)), 1, results)
        self.assertFalse(results[0].startswith("error"), results[0])


class BrokerReservationTests(TempCase):
    """The same rules, on the far side of a privilege boundary."""

    def setUp(self) -> None:
        super().setUp()
        self.controld = load_controld()
        self.socket_dir = tempfile.TemporaryDirectory(prefix="ail")
        self.addCleanup(self.socket_dir.cleanup)
        self.socket_path = Path(self.socket_dir.name) / "c.sock"
        self.store_path = self.root / "control.sqlite3"
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.controld.serve,
            args=(self.socket_path, self.store_path),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: os.getuid(),
            },
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(10), "the control service did not start")
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.client = BrokerBackend(self.socket_path, timeout=10)

    def task_id(self, tail: str) -> str:
        return f"task-ae000000-0000-4000-8000-000000{tail}"

    def test_the_first_caller_wins_and_the_second_is_told_who_did(self):
        first = self.client.reserve(
            dedupe_key="k", task_id=self.task_id("114140"), prompt_sha256="a" * 64
        )
        second = self.client.reserve(
            dedupe_key="k", task_id=self.task_id("114141"), prompt_sha256="a" * 64
        )
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(second["task_id"], first["task_id"])

    def test_concurrent_reservations_resolve_to_exactly_one_task(self):
        """Four clients, four snapshots, one winner."""

        def reserve(index: int):
            return BrokerBackend(self.socket_path, timeout=10).reserve(
                dedupe_key="race",
                task_id=self.task_id(f"11414{index}"),
                prompt_sha256="b" * 64,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(reserve, range(4)))
        winners = {result["task_id"] for result in results}
        created = [result for result in results if result["created"]]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(len(created), 1, "exactly one caller may create the task")

    def test_different_content_under_one_key_is_refused_by_the_server(self):
        self.client.reserve(
            dedupe_key="k", task_id=self.task_id("114140"), prompt_sha256="a" * 64
        )
        with self.assertRaises(AiLinkError) as raised:
            self.client.reserve(
                dedupe_key="k", task_id=self.task_id("114141"), prompt_sha256="c" * 64
            )
        self.assertIn("different content", str(raised.exception))

    def test_execution_profile_is_part_of_a_dedupe_reservation(self):
        """A costly Astra read must never replay a cheaper Sol reservation."""
        self.client.reserve(
            dedupe_key="same-prompt", task_id=self.task_id("114140"),
            prompt_sha256="a" * 64, execution_profile="packet-review",
        )
        with self.assertRaises(AiLinkError) as raised:
            self.client.reserve(
                dedupe_key="same-prompt", task_id=self.task_id("114141"),
                prompt_sha256="a" * 64, execution_profile="astra-investigate-v1",
            )
        self.assertIn("different content", str(raised.exception))

    def test_test_policy_is_part_of_a_dedupe_reservation(self):
        for name, first_policy, second_policy in (
            ("legacy-first", None, "targeted-v1"),
            ("targeted-first", "targeted-v1", None),
        ):
            with self.subTest(name=name):
                first = self.client.reserve(
                    dedupe_key=name, task_id=self.task_id("114140"),
                    prompt_sha256="a" * 64, test_policy=first_policy,
                )
                repeat = self.client.reserve(
                    dedupe_key=name, task_id=self.task_id("114141"),
                    prompt_sha256="a" * 64, test_policy=first_policy,
                )
                self.assertFalse(repeat["created"])
                self.assertEqual(repeat["task_id"], first["task_id"])
                with self.assertRaisesRegex(AiLinkError, "different content"):
                    self.client.reserve(
                        dedupe_key=name, task_id=self.task_id("114141"),
                        prompt_sha256="a" * 64, test_policy=second_policy,
                    )

    def test_legacy_dedupe_table_gains_profile_and_null_means_packet_review(self):
        legacy_path = self.root / "legacy-control.sqlite3"
        old = sqlite3.connect(legacy_path)
        old.execute(
            "CREATE TABLE dedupe (dedupe_key TEXT PRIMARY KEY, task_id TEXT NOT NULL, "
            "prompt_sha256 TEXT NOT NULL, reserved_at TEXT NOT NULL)"
        )
        old.execute(
            "INSERT INTO dedupe VALUES (?, ?, ?, ?)",
            ("legacy", self.task_id("114140"), "a" * 64, self.controld.now_iso()),
        )
        old.commit()
        old.close()
        store = self.controld.ControlStore(legacy_path)
        self.addCleanup(store.close)
        columns = {row[1] for row in store.connection.execute("PRAGMA table_info(dedupe)")}
        self.assertIn("execution_profile", columns)
        with self.assertRaises(ValueError):
            store.reserve(dedupe_key="legacy", task_id=self.task_id("114141"),
                          prompt_sha256="a" * 64, execution_profile="astra-investigate-v1")

    def test_a_released_key_is_free_again(self):
        held = self.task_id("114140")
        self.client.reserve(dedupe_key="k", task_id=held, prompt_sha256="a" * 64)
        self.client.release(dedupe_key="k", task_id=held)
        again = self.client.reserve(
            dedupe_key="k", task_id=self.task_id("114141"), prompt_sha256="a" * 64
        )
        self.assertTrue(again["created"])

    def test_only_the_holder_can_release_a_key(self):
        held = self.task_id("114140")
        self.client.reserve(dedupe_key="k", task_id=held, prompt_sha256="a" * 64)
        self.client.release(dedupe_key="k", task_id=self.task_id("114149"))
        again = self.client.reserve(
            dedupe_key="k", task_id=self.task_id("114141"), prompt_sha256="a" * 64
        )
        self.assertFalse(again["created"], "a stranger's release freed the key")
        self.assertEqual(again["task_id"], held)

    def test_a_reservation_for_a_task_that_never_arrives_expires(self):
        """A client that died mid-submit must not hold a key forever."""
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.close)
        store.reserve(
            dedupe_key="stale",
            task_id=self.task_id("114140"),
            prompt_sha256="a" * 64,
        )
        store.connection.execute(
            "UPDATE dedupe SET reserved_at = ? WHERE dedupe_key = ?",
            ("2020-01-01T00:00:00Z", "stale"),
        )
        store.connection.commit()
        again = store.reserve(
            dedupe_key="stale",
            task_id=self.task_id("114141"),
            prompt_sha256="a" * 64,
        )
        self.assertTrue(again["created"])

    def test_a_key_held_by_a_terminal_task_is_free(self):
        engine = self.engine()
        submitted = self.submit(engine, dedupe_key="done-key")
        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.close)
        for record in Ledger(Store(self.state_dir)).read_verified():
            store.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=os.getuid(),
            )
        store.reserve(
            dedupe_key="done-key",
            task_id=submitted.task.task_id,
            prompt_sha256=submitted.task.packet["prompt_sha256"],
        )
        engine.cancel(submitted.task.task_id, "not needed")
        store.append(
            event="task_cancelled",
            task_id=submitted.task.task_id,
            payload={"reason": "not needed", "cancelled_by": "owner"},
            idempotency_key="cancel:0",
            peer_uid=os.getuid(),
        )
        again = store.reserve(
            dedupe_key="done-key",
            task_id=self.task_id("114141"),
            prompt_sha256="a" * 64,
        )
        self.assertTrue(again["created"], "a cancelled task must not hold its key")

    def test_reserving_takes_the_same_permission_as_proposing(self):
        from fleet_marshal.errors import ForbiddenError

        store = self.controld.ControlStore(self.store_path)
        self.addCleanup(store.close)
        with self.assertRaises(ForbiddenError):
            store.reserve(
                dedupe_key="k",
                task_id=self.task_id("114140"),
                prompt_sha256="a" * 64,
                role="runner",
            )


if __name__ == "__main__":
    unittest.main()
