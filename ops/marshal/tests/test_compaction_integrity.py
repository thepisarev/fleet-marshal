"""Cold readers verify retained source identities and accept old control keys."""

import base64
import datetime as dt
import zlib
from unittest.mock import patch

from fleet_marshal.broker import ControlLedger
from fleet_marshal import compaction
from fleet_marshal.compaction import CHECKPOINT, RETAINED, SUMMARY, retained_payload
from fleet_marshal.control_compaction import FIELDS, compact_control
from fleet_marshal.errors import AiLinkError
from fleet_marshal.results import _GcProjection
from fleet_marshal.util import ZERO_HASH, canonical_json, hash_object, new_event_id

from .harness import TempCase
from .test_broker_cache import RecordingBackend
from .test_control_plane import load_controld
from .test_install_verification import VERIFY_JOURNAL


def reseal(records, first_seq=1):
    previous = ZERO_HASH
    for seq, record in enumerate(records, first_seq):
        record.update(seq=seq, previous_record_sha256=previous)
        unsigned = {k: v for k, v in record.items() if k not in {"record_sha256", "peer_uid", "peer_role"}}
        record["record_sha256"] = previous = hash_object(unsigned)


class CompactionIntegrityTests(TempCase):
    def setUp(self):
        super().setUp()
        self.local = self.engine()
        self.old = self.submit(self.local).task.task_id
        self.local.cancel(self.old, "fixture")
        self.live = self.submit(self.local).task.task_id
        self.future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8)
        self.path = self.root / "control.sqlite3"
        self.control = load_controld().ControlStore(self.path)
        self.addCleanup(self.control.close)
        for record in self.local.ledger.read_verified():
            self.control.append(**{k: record[k] for k in ("event", "task_id", "payload", "idempotency_key")},
                                role="unrestricted", peer_uid=501)

    def test_append_refuses_nonstandard_keys_before_duplicate_checks(self):
        record = self.control.records()[0]
        args = {k: record[k] for k in ("event", "task_id", "payload")}
        head = self.control.head()
        for key in (None, 42, "", "-first", "has space", "x" * 129):
            with self.subTest(key=key), self.assertRaisesRegex(AiLinkError, "idempotency key"):
                self.control.append(**args, idempotency_key=key, peer_uid=501, role="unrestricted")
        self.assertEqual(self.control.head(), head)

    def test_legacy_keys_survive_cold_replay_and_cut_in_wrappers_and_summaries(self):
        records = self.control.records()
        first = {record["task_id"]: record for record in reversed(records)}
        first[self.old]["idempotency_key"] = "old key with spaces"
        first[self.live]["idempotency_key"] = "l" * 130
        reseal(records)
        with self.control.connection as db:
            db.executemany("UPDATE events SET idempotency_key=?,previous_record_sha256=?,record_sha256=? WHERE seq=?",
                           ((r["idempotency_key"], r["previous_record_sha256"], r["record_sha256"], r["seq"])
                            for r in records))
        self.assertEqual(VERIFY_JOURNAL(self.path), (len(records), 2))
        for execute in (False, True):
            self.assertEqual(compact_control(self.path, now=self.future, execute=execute)["legacy_idempotency_keys"], 2)
        self.assertEqual(compact_control(self.path, now=self.future)["legacy_idempotency_keys"], 2)
        self.assertEqual(VERIFY_JOURNAL(self.path), (len(self.control.records()), 2))
        self.control._projection_cache = None
        gc = _GcProjection()
        gc.advance(self.control.connection)
        broker = ControlLedger(RecordingBackend(self.control.records()))
        for states in (self.control.agent_states(), broker._read_snapshot()[1], gc.states):
            for task in (self.live, self.old):
                self.assertIn(first[task]["idempotency_key"], states[task].idempotency_keys)

    def test_missing_task_fails_source_commitment_even_with_resealed_body_and_chain(self):
        self.local.ledger.compact(now=self.future, execute=True)
        records = self.local.ledger.read_verified()
        self.assertEqual(records[0]["event"], CHECKPOINT)
        # Remove a whole live history. Both the remaining state transitions and
        # the resealed envelope are internally consistent.
        body = [r for r in records[1:] if not (r["event"] == RETAINED and r["task_id"] == self.live)]
        self.assertLess(len(body), len(records) - 1)
        header = records[0]
        header["payload"].update(body_count=len(body), body_sha256=hash_object(
            [hash_object([r["event"], r["task_id"], r["payload"]]) for r in body]))
        altered = [header, *body]
        reseal(altered, header["seq"])
        self.local.ledger.store.ledger.write_bytes(b"".join(canonical_json(r) + b"\n" for r in altered))
        broker = ControlLedger(RecordingBackend(altered))
        columns = ",".join(FIELDS)
        slots = ",".join("?" for _ in FIELDS)
        with self.control.connection as db:
            db.execute("DELETE FROM events")
            for record in altered:
                row = {**record, "peer_uid": 501, "peer_role": "retention",
                       "payload": canonical_json(record["payload"]).decode()}
                db.execute(f"INSERT INTO events ({columns}) VALUES ({slots})", tuple(row[k] for k in FIELDS))
            db.execute("PRAGMA user_version=4")
        for read in (self.local.ledger.read_verified, broker.read_verified, self.control.agent_states,
                     lambda: _GcProjection().advance(self.control.connection), lambda: VERIFY_JOURNAL(self.path)):
            with self.assertRaisesRegex(AiLinkError, "source checkpoint commitment"):
                read()

    def test_first_generation_summary_migrates_without_new_events(self):
        # Construct the former full-state format, including a retained live task.
        records = self.local.ledger.read_verified()
        state = self.local.task(self.old)
        legacy = {key: getattr(state, key) for key in compaction._SUMMARY_FIELDS}
        legacy.update({key: [] for key in compaction._ENCODED_FIELDS})
        legacy["idempotency_keys"] = sorted(state.idempotency_keys)
        live = next(r for r in records if r["task_id"] == self.live)
        body = [
            {**records[0], "event": SUMMARY, "task_id": self.old, "payload": legacy},
            {**live, "event": RETAINED, "payload": {"record": live, "peers": {}}},
        ]
        head = records[-1]
        header = {**head, "event": CHECKPOINT, "event_id": new_event_id(), "payload": {
            "old_seq": head["seq"], "old_head": head["record_sha256"], "tasks": 1, "body_count": 2,
            "body_sha256": hash_object([hash_object([r["event"], r["task_id"], r["payload"]]) for r in body]),
            "retained_sha256": hash_object([head["record_sha256"], [live["record_sha256"]]]),
        }}
        segment = [header, *body]
        reseal(segment, head["seq"] + 1)
        self.local.ledger.store.ledger.write_bytes(b"".join(canonical_json(r) + b"\n" for r in segment))
        before = self.local.task(self.live)
        plan = self.local.ledger.compact(now=self.future, execute=True)
        self.assertTrue(plan["executed"])
        self.assertEqual(self.local.task(self.live), before)
        self.assertNotIn("packet", self.local.ledger.read_verified()[1]["payload"])
        self.assertFalse(self.local.ledger.compact(now=self.future, execute=True)["executed"])

    def test_retained_payloads_keep_identity_without_copying_the_signed_envelope(self):
        original = next(row for row in self.control.records() if row["task_id"] == self.live)
        compact_control(self.path, now=self.future, execute=True)
        wrapper = next(row["payload"] for row in self.control.records() if row["task_id"] == self.live)
        self.assertNotIn("record", wrapper)
        self.assertEqual(retained_payload(wrapper), original["payload"])
        self.assertLessEqual(len(canonical_json(wrapper)), len(canonical_json(original["payload"])))

    def test_retained_decoder_rejects_excess_data_and_trailing_streams(self):
        from fleet_marshal.ledger import MAX_RECORD_BYTES
        for compressed in (zlib.compress(b" " * (MAX_RECORD_BYTES + 1)),
                           zlib.compress(b"{}") + zlib.compress(b"{}")):
            with self.assertRaises(AiLinkError):
                retained_payload({"zlib": base64.b64encode(compressed).decode()})

    def test_task_events_cannot_expose_unprojected_suffix_after_verified_checkpoint(self):
        self.local.ledger.compact(now=self.future, execute=True)
        records = self.local.ledger.read_verified()
        backend = RecordingBackend(records)
        client = ControlLedger(backend)
        # The old logical cursor predates the verified window. The second
        # lookup sees a new transition outside the verified snapshot.
        with patch("fleet_marshal.broker.TAIL_WINDOW", 1):
            client._read_snapshot()
            self.local.cancel(self.live, "later")
            newer = self.local.ledger.read_verified()
            read = backend.records
            def changing_history(since=0):
                return newer if since == 0 else read(since)
            with patch.object(backend, "records", side_effect=changing_history):
                events = client.task_events(self.live, 0, 100)
            self.assertEqual([r["event"] for r in events], ["task_prepared"])
