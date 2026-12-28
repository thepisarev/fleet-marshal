"""Result GC: seven days after the task ends (and after acceptance, if any); in-flight bytes stay."""

from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.blobstore import BlobStore, blob_root_lock
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.engine import Engine
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.results import Artifact, ResultStore, _GcProjection, _gc_authority_states, gc_accepted_results
from fleet_marshal.state import apply_event
from fleet_marshal.util import hash_object, new_event_id, new_task_id, sha256

from .harness import TempCase
from .test_inherited_delegation import load_controld


class _CasReader:
    def __init__(self, store):
        self.store = store

    def get(self, digest, kind):
        if not self.store.has_kind(digest, kind):
            return SimpleNamespace(ok=False, sha256=digest, stored_bytes=0, body=b"", error="missing")
        data = self.store.get(digest)
        return SimpleNamespace(ok=True, sha256=digest, stored_bytes=len(data), body=data, error=None)


class AcceptedResultGcTests(TempCase):
    def setUp(self):
        super().setUp()
        self.runner = self.root / "runner-results"
        self.owner = self.root / "owner-results"
        self.owner.mkdir()
        self.results = ResultStore(self.runner)
        self.blobs = BlobStore(self.root / "blobstore")
        self.states = {}
        self.authority = self.root / "control.sqlite3"
        load_controld().ControlStore(self.authority).close()

    def stage(self, *, task_id=None, content=b"saved artifact\n", accepted=False, terminal=True, status="completed",
              stamp="2020-01-01T00:00:00Z", stdout=b"stdout\n"):
        task_id = task_id or new_task_id()
        payload = self.results.persist(
            task_id=task_id, attempt=1, index=1, lane=MAC_CODEX,
            executor="fake", model="fixture", exit_code=0,
            started_at="2026-10-14T10:00:00Z", finished_at="2026-10-14T10:01:00Z",
            prompt_sha256=sha256(b"prompt"), stdout=stdout, stderr=b"",
            final="retained final answer", artifacts=[Artifact("report.md", content)],
        )
        directory = self.results.run_dir(task_id, payload["result_id"])
        for name, entry in payload["blobs"].items():
            data = (directory / {"stdout": "stdout.log", "stderr": "stderr.log",
                                  "final": "final.txt", "meta": "meta.json"}[name]).read_bytes()
            self.blobs.put(data, expected_sha256=entry["sha256"])
            self.blobs.bind_kind(entry["sha256"], "result")
        digest = payload["artifacts"][0]["sha256"]
        self.blobs.put(content, expected_sha256=digest)
        self.blobs.bind_kind(digest, "artifact")
        self.states[task_id] = SimpleNamespace(
            packet={"target_agent": "codex", "target_host": CODEX_MAC},
            results={payload["result_id"]: payload},
            accepted_results={payload["result_id"]: {"accepted_by": "owner", "accepted_at": stamp}} if accepted else {},
            compacted=False, mode="ask", is_terminal=terminal, status=status, lane=MAC_CODEX, route_binding=None, last_seq=0,
            session=None, attempt=1, event_count=0, idempotency_keys=set(), repo="repo", task_id=task_id, unfinished_transfers=set(),
            result={"completed_at": stamp}, failure={"failed_at": stamp},
            cancellation={"cancelled_at": stamp}, terminal_cleanup={"state": "completed"},
        )
        return task_id, payload, directory

    def collect(self, *, execute=True):
        with patch("fleet_marshal.results._gc_authority_snapshot", return_value=_GcProjection(self.states)):
            return gc_accepted_results(
                self.authority, (self.runner, self.owner), self.blobs.root, execute=execute
            )

    def test_expired_cas_reads_report_retention_and_local_report_remains(self):
        task_id, payload, directory = self.stage(accepted=True)
        digest = payload["artifacts"][0]["sha256"]
        self.assertEqual(self.collect(execute=False)["eligible_objects"], 5)
        self.assertTrue(self.blobs.path(digest).exists())
        self.assertEqual(self.collect()["removed_objects"], 5)
        self.assertFalse(self.blobs.path(digest).exists())
        self.assertFalse((directory / "artifacts" / "report.md").exists())
        reader = ResultStore(self.runner, blob_client=_CasReader(self.blobs))
        with self.assertRaisesRegex(AiLinkError, "результат удалён по сроку хранения"):
            reader.load_from_cas(task_id, payload)
        with self.assertRaisesRegex(AiLinkError, "результат удалён по сроку хранения"):
            reader.load_artifact_from_cas(task_id, payload, "report.md")
        state = SimpleNamespace(
            results={payload["result_id"]: payload},
            accepted_results={payload["result_id"]: {"accepted_by": "owner"}},
            latest_result=lambda: payload, mode="ask",
        )
        engine = SimpleNamespace(task=lambda _task_id: state, results=reader)
        with patch.object(reader, "load_from_cas", side_effect=AssertionError("unexpected CAS fallback")):
            self.assertEqual(Engine.load_result(engine, task_id)["final"], "retained final answer")
        self.assertEqual(self.collect()["removed_objects"], 0)

    def test_compacted_cleanup_protects_shared_cas_until_cleanup_completes(self):
        from fleet_marshal.compact_task import gc_bindings

        key, pending, directory = self.stage(content=b"shared cleanup artifact")
        self.stage(content=b"shared cleanup artifact")
        state = self.states[key]
        state.compacted_gc = {}
        state.compacted_gc = gc_bindings(state)
        state.results = {}
        state.compacted = True
        state.cleanup_launch_sha256 = "a" * 64
        state.session = {"session_id": key, "workdir": "repo"}
        state.terminal_cleanup = {"state": "pending"}
        digest = pending["artifacts"][0]["sha256"]
        self.collect()
        self.assertTrue(self.blobs.path(digest).is_file())
        state.terminal_cleanup["state"] = "completed"
        self.collect()
        self.assertFalse(self.blobs.path(digest).exists())
        self.assertFalse((directory / "artifacts" / "report.md").exists())

    def test_new_put_does_not_restore_expired_authority_for_another_kind(self):
        _, payload, _ = self.stage(accepted=True, content=b"new handoff")
        digest = payload["artifacts"][0]["sha256"]
        self.collect()
        self.blobs.put(b"new handoff", expected_sha256=digest)
        self.blobs.bind_kind(digest, "handoff")
        with self.assertRaisesRegex(AiLinkError, "результат удалён по сроку хранения"):
            self.blobs.has_kind(digest, "artifact")
        self.assertTrue(self.blobs.has_kind(digest, "handoff"))
        self.blobs.bind_kind(digest, "artifact")
        self.assertTrue(self.blobs.has_kind(digest, "artifact"))

    def test_shared_unaccepted_or_active_digest_is_never_removed(self):
        _first, payload, _directory = self.stage(accepted=True)
        self.stage(content=b"saved artifact\n", accepted=False, terminal=False)
        digest = payload["artifacts"][0]["sha256"]
        self.assertEqual(self.collect()["removed_objects"], 1)  # unique metadata
        self.assertTrue(self.blobs.path(digest).exists())

    def test_preappend_manifest_protects_uploaded_bytes(self):
        _task, payload, _directory = self.stage(accepted=False)
        self.states.clear()  # persisted locally, CAS published, ledger append not yet done
        self.assertEqual(self.collect()["removed_objects"], 0)
        self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())

    def test_recent_terminal_acceptance_failed_unaccepted_and_pending_cleanup(self):
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        _, recent, _ = self.stage(accepted=True, stamp=now)
        _, failed, _ = self.stage(status="failed", content=b"unaccepted failure")
        key, pending, _ = self.stage(accepted=True, content=b"endpoint CAS proof")
        self.states[key].terminal_cleanup = {"state": "pending"}
        self.states[key].session = {"workdir": "work", "session_id": key}
        key, retrying, _ = self.stage(status="cancelled", content=b"redelivery")
        self.states[key].unfinished_transfers.add(1)
        _, cancelled, _ = self.stage(status="cancelled", content=b"cancelled")
        self.collect()
        for payload in (recent, pending, retrying):
            self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())
        # An old unaccepted result is collected like a cancelled one.
        for payload in (failed, cancelled):
            self.assertFalse(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())

    def test_old_unaccepted_completed_result_is_collected_and_recent_one_kept(self):
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        _, old, _ = self.stage(accepted=False, content=b"old unaccepted result")
        _, recent, _ = self.stage(accepted=False, content=b"recent unaccepted", stamp=now)
        self.collect()
        self.assertFalse(self.blobs.path(old["artifacts"][0]["sha256"]).exists())
        self.assertTrue(self.blobs.path(recent["artifacts"][0]["sha256"]).exists())

    def test_strict_age_boundary_for_signed_disposition_and_acceptance(self):
        from fleet_marshal.results import _result_expired
        from fleet_marshal.util import parse_iso

        task, payload, _ = self.stage(accepted=True)
        state = self.states[task]
        cutoff = parse_iso("2020-01-01T00:00:00Z")
        self.assertFalse(_result_expired(state, payload["result_id"], cutoff))
        self.assertTrue(_result_expired(state, payload["result_id"], cutoff + dt.timedelta(seconds=1)))
        state.accepted_results[payload["result_id"]]["accepted_at"] = "2020-01-02T00:00:00Z"
        self.assertFalse(_result_expired(state, payload["result_id"], cutoff + dt.timedelta(seconds=1)))

    def test_missing_local_manifest_and_shared_preappend_stream(self):
        from shutil import rmtree

        _, payload, directory = self.stage(accepted=True, stdout=b"protect this stream")
        rmtree(directory)
        key, pending, _ = self.stage(stdout=b"protect this stream", content=b"other")
        del self.states[key]
        self.collect()
        self.assertTrue(self.blobs.path(pending["blobs"]["stdout"]["sha256"]).exists())
        self.assertFalse(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())

    def append_acceptance(self, task_id, result_id, *, corrupt=False):
        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        payload = {"result_id": result_id, "accepted_by": "owner"}
        record = {
            "schema_version": 2, "seq": 1, "event": "result_accepted",
            "task_id": task_id, "event_id": new_event_id(),
            "idempotency_key": "accept:" + result_id, "recorded_at": stamp,
            "previous_record_sha256": "0" * 64, "payload": payload,
        }
        with sqlite3.connect(self.authority, timeout=0) as db:
            db.execute(
                "INSERT INTO events (seq,event,event_id,task_id,idempotency_key,recorded_at,"
                "peer_uid,peer_role,previous_record_sha256,record_sha256,payload)"
                " VALUES (1,?,?,?,?,?,0,'owner',?,?,?)",
                (record["event"], record["event_id"], task_id, record["idempotency_key"], stamp,
                 record["previous_record_sha256"], "0" * 64 if corrupt else hash_object(record),
                 json.dumps(payload)),
            )

    def test_concurrent_acceptance_reprotects_shared_bytes_and_local_copy(self):
        first, payload, directory = self.stage(status="cancelled")
        _, other, other_dir = self.stage(accepted=True)
        self.append_acceptance(first, payload["result_id"])
        self.assertEqual(self.collect()["removed_objects"], 1)
        self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())
        self.assertTrue((directory / "artifacts" / "report.md").exists())
        self.assertFalse((other_dir / "artifacts" / "report.md").exists())
        self.assertFalse(self.blobs.path(other["blobs"]["meta"]["sha256"]).exists())

    def test_writer_can_accept_during_fsync_and_revokes_remaining_retirements(self):
        from fleet_marshal import results

        task_id, payload, directory = self.stage(status="cancelled")
        first_sync = True
        sync_dir = results._gc_fsync_dir

        def sync_and_accept(path):
            nonlocal first_sync
            if first_sync:
                first_sync = False
                self.append_acceptance(task_id, payload["result_id"])
            sync_dir(path)

        with patch.object(results, "_gc_fsync_dir", side_effect=sync_and_accept):
            self.assertEqual(self.collect()["removed_objects"], 1)
        digests = sorted(results._result_digests(payload))
        self.assertFalse(self.blobs.path(digests[0]).exists())
        self.assertTrue(all(self.blobs.path(d).exists() for d in digests[1:]))
        self.assertTrue((directory / "artifacts" / "report.md").exists())

    def test_gc_opens_and_queries_sqlite_as_database_owner(self):
        from fleet_marshal import results

        self.stage(accepted=True)
        connect = sqlite3.connect
        observed = []
        # Simulate the root operator without changing the test process credentials.
        identity = self.authority.stat()
        uid, gid = [0], [0]
        owner = SimpleNamespace(st_uid=12345, st_gid=12346)
        switch = results._gc_db_owner

        def as_owner(file_identity):
            self.assertTrue(os.path.samestat(identity, file_identity))
            return switch(owner)

        def observe(*args, **kwargs):
            observed.append((uid[0], gid[0]))
            connection = connect(*args, **kwargs)
            connection.set_trace_callback(lambda _sql: observed.append((uid[0], gid[0])))
            return connection

        with patch.object(results, "_gc_db_owner", side_effect=as_owner), \
             patch.object(os, "geteuid", side_effect=lambda: uid[0]), \
             patch.object(os, "getegid", side_effect=lambda: gid[0]), \
             patch.object(os, "seteuid", side_effect=lambda value: uid.__setitem__(0, value)), \
             patch.object(os, "setegid", side_effect=lambda value: gid.__setitem__(0, value)), \
             patch.object(sqlite3, "connect", side_effect=observe):
            results._gc_authority_snapshot(self.authority)
            self.collect()
        self.assertEqual(set(observed), {(owner.st_uid, owner.st_gid)})
        self.assertEqual((uid[0], gid[0]), (0, 0))

    def test_corrupt_tail_aborts_before_any_delete(self):
        task_id, payload, _ = self.stage(status="cancelled")
        self.append_acceptance(task_id, payload["result_id"], corrupt=True)
        with self.assertRaisesRegex(AiLinkError, "ledger chain"):
            self.collect()
        self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())

    def test_malformed_unregistered_meta_aborts_before_any_delete(self):
        _task, payload, directory = self.stage(accepted=True)
        bad = self.runner / new_task_id() / "r-12345678-1234567890abcdef"
        bad.mkdir(parents=True)
        (bad / "meta.json").write_bytes(b"{broken")
        with self.assertRaisesRegex(AiLinkError, "malformed result metadata"):
            self.collect()
        self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())
        self.assertTrue((directory / "artifacts" / "report.md").exists())

    def test_changed_meta_hash_aborts_before_any_delete(self):
        _task, payload, directory = self.stage(accepted=True)
        meta_path = directory / "meta.json"
        meta = json.loads(meta_path.read_text())
        meta["model"] = "altered"
        meta_path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(AiLinkError, "differs from ledger"):
            self.collect()
        self.assertTrue(self.blobs.path(payload["artifacts"][0]["sha256"]).exists())

    def test_handoff_put_and_bind_is_atomic_against_gc(self):
        _task, payload, _directory = self.stage(accepted=True)
        digest = payload["artifacts"][0]["sha256"]
        holding, release, done = threading.Event(), threading.Event(), threading.Event()

        def handoff():
            with blob_root_lock(self.blobs.root, exclusive=False):
                holding.set()
                release.wait(3)
                self.blobs.bind_kind(digest, "handoff")

        def collector():
            self.collect()
            done.set()

        writer = threading.Thread(target=handoff)
        writer.start()
        self.assertTrue(holding.wait(2))
        cleaner = threading.Thread(target=collector)
        cleaner.start()
        self.assertFalse(done.wait(0.1))
        release.set()
        writer.join(3)
        cleaner.join(3)
        self.assertTrue(done.is_set())
        self.assertTrue(self.blobs.path(digest).exists())

    def test_persist_before_and_after_meta_holds_root_lock_through_publish(self):
        from fleet_marshal import results as module

        for pause_at in ("meta", "publish"):
            with self.subTest(pause_at=pause_at):
                entered, release, finished = threading.Event(), threading.Event(), threading.Event()
                task_id = new_task_id()
                original_write = module._atomic_write
                original_publish = self.results._publish_to_cas

                def write(path, data):
                    if pause_at == "meta" and Path(path).name == "meta.json":
                        entered.set()
                        release.wait(3)
                    return original_write(path, data)

                def publish(*args):
                    if pause_at == "publish":
                        entered.set()
                        release.wait(3)
                    return original_publish(*args)

                def producer():
                    self.stage(task_id=task_id)

                def cleaner():
                    self.collect()
                    finished.set()

                with patch.object(module, "_atomic_write", side_effect=write), \
                     patch.object(self.results, "_publish_to_cas", side_effect=publish):
                    writer = threading.Thread(target=producer)
                    writer.start()
                    self.assertTrue(entered.wait(2))
                    gc = threading.Thread(target=cleaner)
                    gc.start()
                    self.assertFalse(finished.wait(0.1))
                    release.set()
                    writer.join(3)
                    gc.join(3)
                self.assertTrue(finished.is_set())


class AcceptanceAuthorityTests(TempCase):
    def test_owner_family_acceptance_race_is_one_exact_duplicate(self):
        store = load_controld().ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        task_id, result_id = new_task_id(), "r-12345678-1234567890abcdef"
        parent_id = new_task_id()
        store.connection.execute(
            "INSERT INTO events (event,event_id,task_id,idempotency_key,recorded_at,"
            "peer_uid,peer_role,previous_record_sha256,record_sha256,payload) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("result_accepted", new_event_id(), task_id,
             "accept:" + result_id, "2026-10-14T10:02:00Z", 1000,
             "family-authority", "0" * 64, "1" * 64,
             json.dumps({"result_id": result_id, "accepted_by": parent_id})),
        )
        store.connection.commit()
        response = store.append(
            event="result_accepted", task_id=task_id,
            payload={"result_id": result_id, "accepted_by": "owner"},
            idempotency_key="accept:" + result_id, peer_uid=0, role="owner",
        )
        self.assertTrue(response["duplicate"])
        self.assertEqual(response["record"]["payload"]["accepted_by"], parent_id)
        with self.assertRaisesRegex(ValueError, "idempotency key"):
            store.append(
                event="result_accepted", task_id=task_id,
                payload={"result_id": "r-aaaaaaaa-aaaaaaaaaaaaaaaa", "accepted_by": "owner"},
                idempotency_key="accept:" + result_id, peer_uid=0, role="owner",
            )

    def test_gc_reads_verified_live_sqlite_projection(self):
        engine = self.engine()
        prepared = self.submit(engine, mode="review", prompt="Review exact source", target_agent="claude")
        store = load_controld().ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.connection.execute(
                "INSERT INTO events (seq,event,event_id,task_id,idempotency_key,recorded_at,"
                "peer_uid,peer_role,previous_record_sha256,record_sha256,payload)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (record["seq"], record["event"], record["event_id"], record["task_id"],
                 record["idempotency_key"], record["recorded_at"], 0, "owner",
                 record["previous_record_sha256"], record["record_sha256"],
                 json.dumps(record["payload"]))
            )
        store.connection.commit()
        projected = _gc_authority_states(self.root / "control.sqlite3")
        self.assertIn(prepared.task.task_id, projected)
        store.connection.execute('PRAGMA user_version=99')
        with self.assertRaisesRegex(AiLinkError, 'unsupported control projection version'):
            _gc_authority_states(self.root / 'control.sqlite3')
        store.connection.execute('PRAGMA user_version=1')
        store.connection.execute("UPDATE events SET record_sha256=? WHERE seq=1", ("0" * 64,))
        store.connection.commit()
        with self.assertRaisesRegex(AiLinkError, "ledger chain"):
            _gc_authority_states(self.root / "control.sqlite3")

    def test_gc_reprojects_and_verifier_replays_new_control_segment(self):
        import runpy
        from fleet_marshal.control_compaction import compact_control

        engine = self.engine()
        hot = self.submit(engine).task
        old = self.submit(engine, prompt="retired task").task
        engine.cancel(old.task_id, "owner cancelled")
        db_file = self.root / "rotate.sqlite3"
        store = load_controld().ControlStore(db_file)
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.connection.execute(
                "INSERT INTO events (seq,event,event_id,task_id,idempotency_key,recorded_at,"
                "previous_record_sha256,record_sha256,peer_uid,peer_role,payload) "
                "VALUES (:seq,:event,:event_id,:task_id,:idempotency_key,:recorded_at,"
                ":previous_record_sha256,:record_sha256,0,'owner',:payload)",
                {**record, "payload": json.dumps(record["payload"])},
            )
        store.connection.commit()
        snapshot = _GcProjection()
        snapshot.advance(store.connection)
        before = snapshot.states[hot.task_id]
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        with patch("fleet_marshal.control_compaction.retention_enabled", return_value=True):
            self.assertTrue(compact_control(db_file, execute=True, now=future)["executed"])
        touched = snapshot.advance(store.connection)
        self.assertEqual(touched, {old.task_id, hot.task_id})
        self.assertEqual(snapshot.states[hot.task_id], before)
        self.assertEqual(snapshot.states[old.task_id].status, "cancelled")
        verifier = Path(__file__).parents[1] / "install/verify-ai-link-control.py"
        count, tasks = runpy.run_path(str(verifier))["verify_journal"](db_file)
        self.assertEqual((count, tasks), (len(store.records()), 2))

    def test_reducer_requires_strict_ancestor_and_terminal_exact_result(self):
        parent, child, foreign = new_task_id(), new_task_id(), new_task_id()
        result_id = "r-12345678-1234567890abcdef"
        def state(task_id, parent_id=None):
            return SimpleNamespace(
                task_id=task_id, packet={"parent_task_id": parent_id}, compacted=False, status="completed",
                idempotency_keys=set(), results={result_id: {}}, accepted_results={},
                updated_at="", last_seq=0, event_count=0,
            )
        states = {parent: state(parent), child: state(child, parent), foreign: state(foreign)}
        def record(actor):
            return {"event": "result_accepted", "task_id": child,
                    "payload": {"result_id": result_id, "accepted_by": actor},
                    "idempotency_key": "accept:" + result_id, "recorded_at": "2026-10-14T10:02:00Z",
                    "seq": 1}
        for actor in (child, foreign):
            with self.assertRaisesRegex(AiLinkError, "strict ancestor"):
                apply_event(states, record(actor))
            states[child].idempotency_keys.clear()
        apply_event(states, record(parent))
        self.assertIn(result_id, states[child].accepted_results)
        with self.assertRaises(AiLinkError):
            apply_event(states, record(parent))

    def test_reducer_accepts_only_self_bound_standing_root(self):
        task_id = new_task_id()
        result_id = "r-12345678-1234567890abcdef"
        state = SimpleNamespace(
            task_id=task_id, packet={"parent_task_id": None,
                                     "delegation_authority": {"origin": "standing-policy"}},
            compacted=False, status="completed", idempotency_keys=set(), results={result_id: {}},
            accepted_results={}, updated_at="", last_seq=0, event_count=0,
        )
        record = {"event": "result_accepted", "task_id": task_id,
                  "payload": {"result_id": result_id, "accepted_by": task_id},
                  "idempotency_key": "accept:" + result_id,
                  "recorded_at": "2026-10-14T10:02:00Z", "seq": 1}
        ordinary = SimpleNamespace(**{**vars(state), "packet": {"parent_task_id": None},
                                      "idempotency_keys": set(), "accepted_results": {}})
        with self.assertRaisesRegex(AiLinkError, "strict ancestor"):
            apply_event({task_id: ordinary}, record)
        apply_event({task_id: state}, record)
        self.assertIn(result_id, state.accepted_results)

    def test_family_accept_rechecks_scope_and_is_idempotent(self):
        module = load_controld()
        store = module.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        parent, child, foreign = new_task_id(), new_task_id(), new_task_id()
        result_id = "r-12345678-1234567890abcdef"
        states = {
            parent: SimpleNamespace(task_id=parent, packet={"parent_task_id": None}, results={}, accepted_results={}),
            child: SimpleNamespace(task_id=child, packet={"parent_task_id": parent},
                                   results={result_id: {}}, accepted_results={}),
            foreign: SimpleNamespace(task_id=foreign, packet={"parent_task_id": None},
                                     results={result_id: {}}, accepted_results={}),
        }
        calls = []
        def append(**kwargs):
            calls.append(kwargs)
            states[child].accepted_results[result_id] = kwargs["payload"]
        with patch.object(store, "_projection_unlocked", return_value=states), patch.object(store, "append", side_effect=append):
            request = {"task_id": child, "result_id": result_id}
            store.agent_family_accept_result(request, {"task_id": parent}, peer_uid=1000)
            store.agent_family_accept_result(request, {"task_id": parent}, peer_uid=1000)
            self.assertEqual(len(calls), 1)
            with self.assertRaises(ForbiddenError):
                store.agent_family_accept_result(request, {"task_id": child}, peer_uid=1000)
            with self.assertRaises(ForbiddenError):
                store.agent_family_accept_result(request, {"task_id": foreign}, peer_uid=1000)

    def test_standing_root_self_accept_requires_server_proven_purpose(self):
        module = load_controld()
        store = module.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        task_id, result_id = new_task_id(), "r-12345678-1234567890abcdef"
        state = SimpleNamespace(
            task_id=task_id,
            packet={"parent_task_id": None,
                    "delegation_authority": {"origin": "standing-policy"}},
            results={result_id: {}}, accepted_results={},
        )
        def appended(**kwargs):
            state.accepted_results[result_id] = kwargs["payload"]
        request = {"task_id": task_id, "result_id": result_id}
        with patch.object(store, "_projection_unlocked", return_value={task_id: state}), \
             patch.object(store, "append", side_effect=appended) as append:
            with self.assertRaisesRegex(ForbiddenError, "cannot accept its own"):
                store.agent_family_accept_result(
                    request, {"task_id": task_id, "purpose": "managed-provider"}, peer_uid=1000)
            claims = {"task_id": task_id, "purpose": "standing-submitter"}
            self.assertTrue(store.agent_family_accept_result(request, claims, peer_uid=1000)["accepted"])
            self.assertTrue(store.agent_family_accept_result(request, claims, peer_uid=1000)["accepted"])
            append.assert_called_once()


if __name__ == "__main__":
    unittest.main()
