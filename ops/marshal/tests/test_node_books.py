"""Exercise the observer against endpoint-shaped files, without an endpoint process."""

import base64
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal import node_books
from fleet_marshal.agent_protocol import ATTEMPT_RESULT, ATTEMPTS_SHADOW, parse_request
from fleet_marshal.result_transfer import FROZEN_RESULT_FILES, MAX_PUSHED_RESULT_BYTES, PushedResultError
from fleet_marshal.util import canonical_json, new_task_id, sha256

PACKET = "a" * 64
PAYLOAD = "d" * 64
BOOT = "b" * 64


class NodeBooksTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tasks = self.root / "tasks"
        self.tasks.mkdir()
        self.database = self.root / "node-books.sqlite3"
        self.now = 100000
        self.books = self.open_books()
        self.task = new_task_id()
        self.attempt = self.new_attempt(self.task)
        no_process = AssertionError("the observer must run in process")
        for target, attr in ((subprocess, "Popen"), (os, "fork"), (os, "posix_spawn")):
            guard = patch.object(target, attr, side_effect=no_process)
            guard.start()
            self.addCleanup(guard.stop)
        boot = patch.object(node_books, "endpoint_boot", return_value=BOOT)
        boot.start()
        self.addCleanup(boot.stop)

    def open_books(self):
        books = node_books.NodeBooks(self.database, self.tasks, clock=lambda: self.now)
        self.addCleanup(books.close)
        return books

    def new_attempt(self, task, n=1):
        path = self.tasks / task / f"attempt-{n}"
        path.mkdir(parents=True)
        return path

    def write(self, filename, data, directory=None):
        path = (directory or self.attempt) / filename
        path.write_bytes(canonical_json(data))
        return path

    def accept(self, payload=PAYLOAD, path=None):
        # The keys of a live record. Its capability holds no digest of the packet.
        self.write("acceptance.json", {
            "task_id": self.task, "attempt": int((path or self.attempt).name[8:]), "payload_sha256": payload, "state": "accepted",
            "mode": "read-only", "capability": {"lane": "mac-codex", "node_id": "nd-1", "lease_id": "x"},
        }, path)

    def rows(self):
        self.books.scan()
        return self.books.report()["attempts"]

    def phase(self):
        return self.rows()[0]["phase"]

    def finish(self, payload=PAYLOAD, project="demo"):
        """What a worker leaves beside the snapshot: the binding and the result record."""
        (self.attempt / "identity").write_text(f"demo|{payload}\n")
        self.write("meta.json", {"state": "done", "task_id": self.task, "attempt": 1, "project": project})

    def terminal(self, n, *, mode=0o500, files=None):
        path = self.attempt / f"terminal-{n}"
        path.mkdir()
        contents = files if files is not None else {"meta": b"", "final": b""}
        if files is not None:
            for name, data in files.items():
                file = path / FROZEN_RESULT_FILES[name]
                file.write_bytes(data)
                file.chmod(0o400)
        manifest = self.write("manifest.json", {
            "schema_version": 1, "task_id": self.task, "attempt": 1, "generation": n,
            "packet_sha256": PAYLOAD, "remote_state": "done",
            "files": [{"name": name, "bytes": len(data), "sha256": sha256(data)}
                      for name, data in contents.items()],
        }, path)
        with manifest.open("ab") as stream:
            stream.write(b"\n")
        manifest.chmod(0o400)
        path.chmod(mode)
        self.addCleanup(lambda: path.chmod(0o700) if path.exists() else None)
        return manifest

    def test_real_files_all_phases_and_removal(self):
        self.write("start.attempted", {"task_id": self.task, "attempt": 1})
        self.assertEqual(self.phase(), "starting")
        self.accept()
        self.assertEqual(self.phase(), "accepted")
        (self.attempt / "provider-started").touch()
        (self.attempt / "child.pid").write_text(str(os.getpid()))
        (self.attempt / "child.boot").write_text(BOOT)
        start = node_books.passive_process_start(os.getpid()) if os.uname().sysname == "Darwin" else PACKET
        self.assertIsNotNone(start)
        self.books.process_start = lambda pid: start
        (self.attempt / "child.start").write_text(start)
        self.assertEqual(self.phase(), "running")
        with patch.object(os, "kill", side_effect=ProcessLookupError):
            self.assertEqual(self.phase(), "accepted")
            self.assertEqual(self.phase(), "lost")
        self.write("meta.json", {"state": "done"})
        self.assertEqual(self.phase(), "running", "a record that names no attempt proves nothing")
        self.write("meta.json", {"state": "done", "task_id": self.task, "attempt": 1})
        self.assertEqual(self.phase(), "ended")
        manifest = self.terminal(1)
        row = self.rows()[0]
        self.assertEqual(row["result_sha256"], sha256(manifest.read_bytes()))
        self.assertEqual(row["payload_sha256"], PAYLOAD)
        self.assertEqual(self.phase(), "sealed")
        self.write("cleaned.json", {"state": "cleaning"})
        self.assertEqual(self.phase(), "sealed")
        self.write("cleaned.json", {"state": "cleaned"})
        self.assertEqual(self.phase(), "cleaned")
        manifest.parent.chmod(0o700)
        manifest.unlink()
        self.attempt.rename(self.root / "gone")
        self.assertEqual(self.phase(), "removed")

    def test_two_attempts_partial_files_and_disappearance(self):
        second = self.new_attempt(self.task, 2)
        self.accept(path=second)
        (self.attempt / "acceptance.json").write_text('{"capability":')
        self.write("start.attempted", {"deadline_at": 10})
        self.assertEqual([(row["attempt"], row["phase"]) for row in self.rows()],
                         [(1, "starting"), (2, "accepted")])
        self.accept()
        meta = self.write("meta.json", {"state": "done"})
        read_record = node_books.read_record

        def read_racing(fd, name, *args, **kwargs):
            if name == "meta.json":
                meta.unlink(missing_ok=True)
            return read_record(fd, name, *args, **kwargs)

        with patch.object(node_books, "read_record", side_effect=read_racing):
            self.assertEqual(self.phase(), "accepted")
        self.assertFalse(meta.exists())

    def test_symlinks_hardlinks_and_unsafe_seals(self):
        outside = self.write("outside", {"state": "cleaned"}, self.root)
        (self.attempt / "cleaned.json").symlink_to(outside)
        os.link(outside, self.attempt / "meta.json")
        (self.tasks / new_task_id()).symlink_to(self.attempt.parent)
        (self.attempt.parent / "attempt-2").symlink_to(self.attempt)
        self.accept()
        first = self.terminal(1, mode=0o700)
        self.assertEqual([(row["attempt"], row["phase"]) for row in self.rows()], [(1, "accepted")])
        first.parent.chmod(0o500)
        first.chmod(0o600)
        self.assertEqual(self.phase(), "accepted")
        first.chmod(0o400)
        self.terminal(2)
        self.assertEqual(self.phase(), "accepted")  # Endpoint rejects multiple publications.
        self.books.root = self.root / "alias"
        self.books.root.symlink_to(self.tasks)
        self.assertFalse(self.books.scan())

    def test_birth_fence_conflict_restart_and_database_loss(self):
        self.accept()
        (self.attempt / "provider-started").touch()
        (self.attempt / "runner.pid").write_text(str(os.getpid()))
        (self.attempt / "runner.boot").write_text("c" * 64)
        (self.attempt / "runner.start").write_text(PACKET)
        self.assertEqual(self.phase(), "accepted")
        self.assertEqual(self.phase(), "lost")
        self.accept("f" * 64)
        first = self.rows()[0]
        self.assertEqual((first["phase"], first["payload_sha256"]), ("conflict", PAYLOAD))
        old = self.books.report()
        self.books.close()
        self.books = self.open_books()
        new = self.books.report()
        self.assertEqual(new["instance"], old["instance"])
        self.assertGreater(new["counter"], old["counter"])
        self.assertEqual(new["attempts"], [first])
        self.books.close()
        self.database.unlink()
        self.books = self.open_books()
        self.assertNotEqual(self.books.report()["instance"], old["instance"])

    def test_second_scan_opens_no_finished_attempt(self):
        self.write("cleaned.json", {"state": "cleaned"})
        for _ in range(4999):
            path = self.new_attempt(new_task_id())
            self.write("cleaned.json", {"state": "cleaned"}, path)
        self.assertEqual(len(self.rows()), 5000)
        with patch.object(node_books, "read_record", side_effect=AssertionError("read finished files")):
            self.assertEqual(len(self.rows()), 5000)
        self.now += node_books.DAY + 1
        self.assertEqual(self.books.report()["attempts"], [])

    def test_work_finished_before_the_books_is_not_news(self):
        self.now = 10 * node_books.DAY
        self.write("cleaned.json", {"state": "cleaned"})
        os.utime(self.attempt, (self.now - 2 * node_books.DAY,) * 2)
        recent = self.new_attempt(new_task_id())
        self.write("cleaned.json", {"state": "cleaned"}, recent)
        os.utime(recent, (self.now - 60,) * 2)
        self.assertEqual([row["last_change"] for row in self.rows()], [self.now - 60])
        self.assertEqual(self.books.db.execute("SELECT count(*) FROM attempts").fetchone()[0], 2)

    def test_a_directory_in_place_of_a_record_leaks_nothing_and_stops_nobody(self):
        (self.attempt / "meta.json").mkdir()
        self.accept()
        other = self.new_attempt(new_task_id())
        self.write("start.attempted", {}, other)
        self.write("start.attempted", {"deadline_at": 1}, other)
        self.rows()
        fds = "/dev/fd" if os.path.isdir("/dev/fd") else "/proc/self/fd"
        before = len(os.listdir(fds))
        for _ in range(5):
            self.assertEqual(sorted(row["phase"] for row in self.rows()), ["accepted", "starting"])
        self.assertEqual(len(os.listdir(fds)), before)

    def test_one_unreadable_attempt_keeps_its_row_and_the_others_go_on(self):
        self.accept()
        other = self.new_attempt(new_task_id())
        self.write("start.attempted", {"deadline_at": 1}, other)
        self.rows()
        real = self.books._observe

        def broken(fd, key, *args):
            if key[0] == self.task:
                raise OSError("input/output error")
            return real(fd, key, *args)

        with patch.object(self.books, "_observe", side_effect=broken):
            self.assertEqual(sorted(row["phase"] for row in self.rows()), ["accepted", "starting"])

    def test_report_size_limit(self):
        self.accept()
        self.books.scan()
        with patch.object(node_books, "MAX_SHADOW_BYTES", 100):
            self.assertIsNone(self.books.report())

    def test_result_publication_retry_once_and_restart(self):
        self.accept()
        self.books.scan()
        files = {"meta": b"meta", "final": b"final"}
        stop = FakeStop(23)
        attempts, scans, log = [], [], []
        scan = self.books.scan
        stop.wait = self.publish_when_waiting(stop, lambda: (self.finish(), self.terminal(1, files=files)))

        def census(**options):
            scans.append(stop.now)
            return scan(**options)

        def exchange(frame):
            request = parse_request(frame)
            if request["op"] == "ping":
                return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW, ATTEMPT_RESULT]})
            if request["op"] == ATTEMPTS_SHADOW:
                return canonical_json({"ok": True})
            attempts.append(stop.now)
            body = request["request"]
            self.assertEqual(body["task"], self.task)
            self.assertEqual(body["attempt"], 1)
            manifest = self.attempt / "terminal-1" / "manifest.json"
            self.assertEqual(base64.b64decode(body["manifest"]), manifest.read_bytes())
            self.assertEqual({name: base64.b64decode(raw) for name, raw in body["files"].items()}, files)
            if len(attempts) < 3:
                raise TimeoutError()
            return canonical_json({"ok": True, "stored": True})

        with patch.object(self.books, "scan", side_effect=census):
            node_books.publish(self.books, exchange, stop, log.append, monotonic=lambda: stop.now)
        self.assertEqual(attempts, [2, 7, 12])
        self.assertEqual(scans, [0, 15])
        self.assertEqual(log, ["result delivery: TimeoutError"])
        stop = FakeStop(6)
        node_books.publish(self.open_books(), exchange, stop, log.append, monotonic=lambda: stop.now)
        self.assertEqual(attempts, [2, 7, 12])

    @staticmethod
    def publish_when_waiting(stop, seal):
        wait = stop.wait

        def publish(seconds):
            if not stop.now:
                seal()
            return wait(seconds)

        return publish

    def test_unoffered_oversized_and_changed_results_are_never_sent(self):
        self.accept()
        self.books.scan()
        self.finish()
        result = self.terminal(1, files={"meta": b"meta", "final": b"binary"})
        final = result.parent / "final.txt"
        final.chmod(0o600)
        final.write_bytes(b"broken")
        final.chmod(0o400)
        for operations, limit, expected in (
            ([], MAX_PUSHED_RESULT_BYTES, []),
            ([ATTEMPT_RESULT], 10, ["result: oversized-result"]),
            ([ATTEMPT_RESULT], MAX_PUSHED_RESULT_BYTES, ["result: wrong-digest"]),
        ):
            with self.subTest(operations=operations, limit=limit):
                self.books.db.execute("UPDATE attempts SET result_delivery = 0")
                self.books.db.commit()
                stop = FakeStop(8)
                logged = []

                def exchange(frame):
                    self.assertEqual(parse_request(frame)["op"], "ping")
                    return canonical_json({"ok": True, "operations": operations})

                with patch("fleet_marshal.result_transfer.MAX_PUSHED_RESULT_BYTES", limit):
                    node_books.publish(self.books, exchange, stop, logged.append, monotonic=lambda: stop.now)
                self.assertEqual(logged, expected)

    def test_a_snapshot_without_its_exact_binding_is_never_sent(self):
        self.accept()
        self.books.scan()
        self.terminal(1, files={"meta": b"meta", "final": b"final"})
        for broken in (lambda: None, lambda: self.finish("f" * 64), lambda: self.finish(project="other")):
            broken()
            with self.assertRaisesRegex(PushedResultError, "wrong-identity"):
                self.books.result_delivery(self.task, PAYLOAD)
        self.finish()
        self.assertIsNotNone(self.books.result_delivery(self.task, PAYLOAD))

    def test_a_scan_between_record_and_seal_does_not_delay_the_delivery(self):
        self.accept()
        self.books.scan()
        self.finish()
        self.assertEqual(self.phase(), "ended")
        self.assertEqual([task for task, _ in self.books.pending_deliveries()], [self.task])

    def test_explicit_migration_keeps_old_rows_and_follows_moving_ones(self):
        legacy = self.root / "legacy.sqlite3"
        with sqlite3.connect(legacy) as db:
            db.executescript("""
                CREATE TABLE attempts (
                    task TEXT NOT NULL, attempt INTEGER NOT NULL, payload_sha256 TEXT,
                    phase TEXT NOT NULL, result_sha256 TEXT, first_seen INTEGER NOT NULL,
                    last_change INTEGER NOT NULL, PRIMARY KEY (task, attempt)
                );
            """)
            db.execute("INSERT INTO attempts VALUES (?, 1, ?, 'accepted', NULL, 1, 2)", (self.task, PAYLOAD))
        reopened = node_books.NodeBooks(legacy, self.tasks)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.pending_deliveries(), [(self.task, PAYLOAD)])
        self.assertEqual(reopened.report()["attempts"][0]["first_seen"], 1)
        self.assertNotIn("result_delivery", reopened.report()["attempts"][0])


class FakeStop:
    def __init__(self, end):
        self.now = 0
        self.end = end

    def is_set(self):
        return self.now >= self.end

    def wait(self, seconds):
        self.now += seconds
        return self.is_set()


class PublisherTests(unittest.TestCase):
    class Books:
        def scan(self, *, stop):
            return True

        def report(self):
            return {"complete": True, "attempts": []}

    def run_exchange(self, exchange, stop, books=None):
        logged = []
        node_books.publish(books or self.Books(), exchange, stop, logged.append, monotonic=lambda: stop.now)
        return logged

    def test_old_center_negotiation_and_idle_cadence(self):
        stop = FakeStop(623)
        calls = []

        def exchange(frame):
            op = parse_request(frame)["op"]
            calls.append((stop.now, op))
            operations = [ATTEMPTS_SHADOW] if stop.now >= 600 else []
            return canonical_json({"ok": True, "operations": operations})

        self.assertFalse(self.run_exchange(exchange, stop))
        self.assertEqual(calls, [(0, "ping"), (600, "ping"), (600, ATTEMPTS_SHADOW)])
        stop = FakeStop(330)
        calls.clear()

        def supported(frame):
            calls.append((stop.now, parse_request(frame)["op"]))
            return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW]})

        self.run_exchange(supported, stop)
        self.assertEqual(calls, [(0, "ping"), (0, ATTEMPTS_SHADOW), (300, ATTEMPTS_SHADOW)])

    def test_a_missing_attempt_directory_sends_no_old_rows(self):
        stop = FakeStop(40)
        calls = []

        def exchange(frame):
            calls.append((stop.now, parse_request(frame)["op"]))
            return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW]})

        class Missing(self.Books):
            def scan(self, *, stop):
                return False

        self.assertEqual(self.run_exchange(exchange, stop, Missing()), ["scan: AiLinkError"])
        self.assertNotIn(ATTEMPTS_SHADOW, [op for _, op in calls])

    def test_an_old_attempt_never_cleaned_does_not_keep_the_fast_pace(self):
        stop = FakeStop(301)
        calls = []

        def exchange(frame):
            calls.append((stop.now, parse_request(frame)["op"]))
            return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW]})

        class Leftover(self.Books):
            def report(self):
                return {"complete": True, "attempts": [{"phase": "ended"}, {"phase": "sealed"}]}

        self.run_exchange(exchange, stop, Leftover())
        self.assertEqual(calls, [(0, "ping"), (0, ATTEMPTS_SHADOW), (300, ATTEMPTS_SHADOW)])

    def test_active_cadence_and_oversize_log(self):
        stop = FakeStop(76)
        calls = []

        def exchange(frame):
            calls.append((stop.now, parse_request(frame)["op"]))
            return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW]})

        class Active(self.Books):
            def report(self):
                if stop.now >= 45:
                    return None
                return {"complete": True, "attempts": [{"phase": "running"}]}

        self.assertEqual(self.run_exchange(exchange, stop, Active()), ["report exceeds 2 MiB"])
        self.assertEqual(calls, [(0, "ping"), *[(t, ATTEMPTS_SHADOW) for t in (0, 15, 30)]])

    def test_refusal_timeout_backoff_and_one_in_flight(self):
        stop = FakeStop(125)
        calls = []
        in_flight = threading.Lock()
        scans = []

        class Books(self.Books):
            def scan(self, *, stop):
                scans.append(stop.now)
                return True

        def exchange(frame):
            self.assertTrue(in_flight.acquire(blocking=False))
            try:
                if parse_request(frame)["op"] == "ping":
                    return canonical_json({"ok": True, "operations": [ATTEMPTS_SHADOW]})
                calls.append(stop.now)
                if len(calls) > 1:
                    raise TimeoutError()
                return canonical_json({"ok": False})
            finally:
                in_flight.release()

        log = self.run_exchange(exchange, stop, Books())
        self.assertEqual(calls, [0, 15, 45, 105])
        self.assertEqual(scans, list(range(0, 125, 15)))
        self.assertEqual(log, ["report: AiLinkError", "report: TimeoutError"])
