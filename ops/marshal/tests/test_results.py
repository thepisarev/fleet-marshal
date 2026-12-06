"""Persistent results and worker receipts.

Completed results remain retrievable after the transport disconnects.
The authority requires a worker receipt to verify a test run.
"""

from __future__ import annotations

import json
import hashlib
import os
import base64
import io
import unittest
import zipfile
import tracemalloc
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.core_profile import COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.events import EVENT_SPECS
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
from fleet_marshal.receipts import PRODUCER, ReceiptWriter
from fleet_marshal.resultfile import MAX_CHANGED_PATHS, SCHEMA_VERSION, parse_result_file
from fleet_marshal.results import (
    MAX_STREAM_BYTES,
    Artifact,
    FileArtifact,
    ResultQuarantinedError,
    ResultStore,
)
from fleet_marshal.util import hash_object, new_result_id, new_task_id, sha256

from .harness import TempCase


EXAMPLE_WORKER = "node-a"
# Build credential-shaped values at runtime so they remain synthetic fixtures.
FAKE_SECRET = "fixture-" + "x" * 24


class ResultStoreTests(TempCase):
    def test_artifact_ledger_size_is_not_limited_to_one_gib(self):
        payload = self.persist(artifacts=[Artifact("result.patch", b"fixture")],
                               base_sha="a" * 40, result_sha="b" * 40)
        large = 2 * 1024 * 1024 * 1024
        payload["artifacts"][0]["bytes"] = large
        payload["provenance"]["artifacts"][0]["bytes"] = large
        EVENT_SPECS["run_result_recorded"].validate(payload)
        for invalid in (-1, True, "2147483648"):
            with self.subTest(invalid=invalid):
                payload["artifacts"][0]["bytes"] = invalid
                with self.assertRaises(AiLinkError):
                    EVENT_SPECS["run_result_recorded"].validate(payload)

    def test_file_artifact_above_old_aggregate_limit_uses_bounded_memory(self):
        source = self.root / "large.patch"
        checksum = hashlib.sha256()
        block = b"x" * (1024 * 1024)
        with source.open("wb") as handle:
            for _ in range(129):
                handle.write(block)
                checksum.update(block)
        tracemalloc.start()
        try:
            payload = self.persist(artifacts=[FileArtifact("result.patch", source, checksum.hexdigest(), source.stat().st_size)])
            self.store.load(self.task_id, payload)
            # Exact retry validates frozen artifacts without loading the file.
            self.assertEqual(self.persist()["artifacts"], payload["artifacts"])
            self.assertLess(tracemalloc.get_traced_memory()[1], 5 * len(block))
        finally:
            tracemalloc.stop()
        self.assertEqual(payload["artifacts"], [{"path": "result.patch", "bytes": source.stat().st_size,
                                               "sha256": checksum.hexdigest()}])

    def test_file_artifact_read_failure_keeps_previous_file_and_removes_staging(self):
        from fleet_marshal.results import _artifact_file
        source, target = self.root / "source", self.root / "target"
        source.write_bytes(b"new")
        target.write_bytes(b"previous")
        with patch("fleet_marshal.results.os.pread", side_effect=OSError("read failed")):
            with self.assertRaises(OSError):
                _artifact_file(source, target)
        self.assertEqual(target.read_bytes(), b"previous")
        self.assertEqual(list(self.root.glob(".artifact-*")), [])
        link = self.root / "link"
        link.symlink_to(source)
        with self.assertRaises(OSError):
            _artifact_file(link, target)
        self.assertEqual(target.read_bytes(), b"previous")

    def test_changed_spool_cannot_replace_verified_transfer_digest(self):
        from fleet_marshal.results import _artifact_file
        source, target = self.root / "spool", self.root / "saved"
        source.write_bytes(b"changed")
        target.write_bytes(b"previous")
        expected = (hashlib.sha256(b"original").hexdigest(), len(b"original"))
        with self.assertRaisesRegex(AiLinkError, "verified transfer binding"):
            _artifact_file(source, target, expected)
        self.assertEqual(target.read_bytes(), b"previous")
        self.assertEqual(list(self.root.glob(".artifact-*")), [])

    def setUp(self) -> None:
        super().setUp()
        self.store = ResultStore(self.root / "results")
        self.task_id = new_task_id()

    def persist(self, **overrides):
        values = dict(
            task_id=self.task_id,
            attempt=1,
            index=1,
            lane=MAC_CODEX,
            executor="fake",
            model="gpt-5.6-terra",
            exit_code=0,
            started_at="2026-08-12T12:00:00Z",
            finished_at="2026-08-12T12:04:00Z",
            prompt_sha256=sha256(b"prompt"),
            stdout=b"stdout bytes\n",
            stderr=b"stderr bytes\n",
            final="the review text",
        )
        values.update(overrides)
        return self.store.persist(**values)

    @staticmethod
    def ooxml(*, secret: bool = False, expanded: int = 0) -> bytes:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            body = "TOKEN=secret-value-123456789" if secret else "ordinary report"
            archive.writestr("word/document.xml", body)
            if expanded:
                archive.writestr("word/large.xml", b"x" * expanded)
        return output.getvalue()

    def test_common_documents_and_media_are_allowed_by_exact_signature(self):
        artifacts = [
            Artifact("report.docx", self.ooxml()),
            Artifact("voice.mp3", b"ID3\x04\x00\x00fixture"),
            Artifact("clip.mp4", b"\x00\x00\x00\x18ftypisomfixture"),
            Artifact("sound.wav", b"RIFF\x00\x00\x00\x00WAVEfixture"),
        ]
        payload = self.persist(artifacts=artifacts)
        self.assertEqual(len(payload["artifacts"]), 4)

    def test_artifact_content_and_format_do_not_block_publication(self):
        for index, artifact in enumerate(
            (
                Artifact("fake.docx", b"not a zip"),
                Artifact("secret.docx", self.ooxml(secret=True)),
                Artifact("fake.mp4", b"MZ executable"),
            ),
            start=20,
        ):
            with self.subTest(path=artifact.path):
                result = self.persist(index=index, artifacts=[artifact])
                self.assertEqual(result["artifacts"][0]["sha256"], sha256(artifact.data))

    def test_everything_needed_to_read_a_result_later_is_on_disk(self):
        payload = self.persist()
        directory = self.store.run_dir(self.task_id, payload["result_id"])
        for name in ("stdout.log", "stderr.log", "final.txt", "meta.json"):
            self.assertTrue((directory / name).is_file(), name)
            self.assertEqual((directory / name).stat().st_mode & 0o777, 0o600)
        meta = json.loads((directory / "meta.json").read_text())
        self.assertEqual(meta["executor"], "fake")
        self.assertEqual(meta["model"], "gpt-5.6-terra")
        self.assertEqual(meta["exit_code"], 0)
        self.assertEqual(meta["prompt_sha256"], sha256(b"prompt"))
        self.assertIn("persisted_at", meta)

    def test_reading_a_result_verifies_it_against_the_ledger_hashes(self):
        payload = self.persist()
        loaded = self.store.load(self.task_id, payload)
        self.assertEqual(loaded["final"], "the review text")
        self.assertEqual(loaded["stdout"], "stdout bytes\n")

    def test_a_modified_blob_is_detected_rather_than_returned(self):
        payload = self.persist()
        target = self.store.run_dir(self.task_id, payload["result_id"]) / "final.txt"
        os.chmod(target, 0o600)
        target.write_text("rewritten answer", encoding="utf-8")
        with self.assertRaises(AiLinkError) as raised:
            self.store.load(self.task_id, payload)
        self.assertIn("does not match the hash recorded in the ledger", str(raised.exception))

    def test_a_missing_blob_is_an_error_not_an_empty_result(self):
        payload = self.persist()
        (self.store.run_dir(self.task_id, payload["result_id"]) / "final.txt").unlink()
        with self.assertRaises(AiLinkError) as raised:
            self.store.load(self.task_id, payload)
        self.assertIn("missing", str(raised.exception))

    def test_two_results_for_one_attempt_never_overwrite_each_other(self):
        first = self.persist(index=1, final="first round")
        second = self.persist(index=2, final="second round")
        self.assertNotEqual(first["result_id"], second["result_id"])
        self.assertEqual(self.store.load(self.task_id, first)["final"], "first round")
        self.assertEqual(self.store.load(self.task_id, second)["final"], "second round")

    def test_shared_changed_path_bound_is_exact_and_survives_persistence(self):
        paths = [f"src/path-{index:04d}.py" for index in range(300)]
        payload = self.persist(
            base_sha="a" * 40,
            result_sha="b" * 40,
            changed_paths=paths,
        )
        loaded = self.store.load(self.task_id, payload)
        self.assertEqual(payload["provenance"]["changed_paths"], paths)
        self.assertEqual(loaded["provenance"]["changed_paths"], paths)

        maximum = [f"src/max-{index:04d}.py" for index in range(MAX_CHANGED_PATHS)]
        accepted = self.persist(
            index=2,
            base_sha="a" * 40,
            result_sha="c" * 40,
            changed_paths=maximum,
        )
        self.assertEqual(len(accepted["provenance"]["changed_paths"]), MAX_CHANGED_PATHS)
        EVENT_SPECS["run_result_recorded"].validate(accepted)
        overflow_payload = {
            **accepted,
            "provenance": {
                **accepted["provenance"],
                "changed_paths": maximum + ["src/overflow.py"],
            },
        }
        with self.assertRaisesRegex(AiLinkError, "bounded list"):
            EVENT_SPECS["run_result_recorded"].validate(overflow_payload)
        with self.assertRaisesRegex(AiLinkError, "sorted, unique and bounded"):
            self.persist(
                index=3,
                base_sha="a" * 40,
                result_sha="d" * 40,
                changed_paths=maximum + ["src/overflow.py"],
            )

    def test_result_file_uses_the_same_4096_changed_path_bound(self):
        paths = [f"src/result-{index:04d}.py" for index in range(MAX_CHANGED_PATHS)]
        document = {
            "schema_version": SCHEMA_VERSION,
            "task_id": self.task_id,
            "packet_sha256": "a" * 64,
            "generation": 1,
            "status": "completed",
            "commit": "b" * 40,
            "branch": "ai-link/example",
            "diff_sha256": "c" * 64,
            "report": "complete",
            "questions": [],
            "worker_receipts": [],
            "exit_code": 0,
            "changed_paths": paths,
            "tests": [],
        }
        parsed = parse_result_file(
            json.dumps(document).encode("utf-8"),
            task_id=self.task_id,
            packet_sha256="a" * 64,
            mode="implement",
            generation=1,
        )
        self.assertEqual(len(parsed["changed_paths"]), MAX_CHANGED_PATHS)
        with self.assertRaisesRegex(AiLinkError, "bounded list"):
            parse_result_file(
                json.dumps({**document, "changed_paths": paths + ["src/overflow.py"]}).encode(
                    "utf-8"
                ),
                task_id=self.task_id,
                packet_sha256="a" * 64,
                mode="implement",
                generation=1,
            )

    def test_huge_output_is_truncated_and_says_so(self):
        payload = self.persist(stdout=b"x" * (MAX_STREAM_BYTES + 4096))
        self.assertTrue(payload["truncated"])
        loaded = self.store.load(self.task_id, payload)
        self.assertIn("output truncated", loaded["stdout"])
        self.assertLessEqual(payload["blobs"]["stdout"]["bytes"], MAX_STREAM_BYTES)

    def test_artifacts_are_hashed_and_cannot_escape_the_store(self):
        payload = self.persist(artifacts=[Artifact("reports/summary.md", b"# summary\n")])
        self.assertEqual(payload["artifacts"][0]["sha256"], sha256(b"# summary\n"))
        self.store.load(self.task_id, payload)
        for hostile in ("../escape.md", "/etc/passwd", "a/../../b"):
            with self.assertRaises(AiLinkError):
                self.persist(index=3, artifacts=[Artifact(hostile, b"x")])

    def test_a_symlinked_blob_is_refused(self):
        payload = self.persist()
        directory = self.store.run_dir(self.task_id, payload["result_id"])
        elsewhere = self.root / "elsewhere.txt"
        elsewhere.write_text("attacker content", encoding="utf-8")
        (directory / "final.txt").unlink()
        (directory / "final.txt").symlink_to(elsewhere)
        with self.assertRaises(AiLinkError) as raised:
            self.store.load(self.task_id, payload)
        self.assertIn("symlink", str(raised.exception))


class FakeCas:
    def put_file(self, path, *, expected_sha256):
        return self.put("artifact", path.read_bytes(), expected_sha256=expected_sha256)

    def __init__(self, fail_after: int | None = None) -> None:
        self.values: dict[tuple[str, str], bytes] = {}
        self.puts: list[tuple[str, str]] = []
        self.fail_after = fail_after

    def put(self, kind, data, *, expected_sha256):
        self.puts.append((kind, expected_sha256))
        if self.fail_after is not None and len(self.puts) > self.fail_after:
            return SimpleNamespace(
                ok=False, sha256=expected_sha256, bytes=0, stored_bytes=0, body=b"", error="injected failure"
            )
        key = (kind, expected_sha256)
        existing = self.values.get(key)
        if existing is not None and existing != data:
            return SimpleNamespace(
                ok=False, sha256=expected_sha256, bytes=0, stored_bytes=0, body=b"", error="collision"
            )
        self.values[key] = data
        return SimpleNamespace(
            ok=True, sha256=expected_sha256, bytes=0, stored_bytes=len(data), body=b"", error=None
        )

    def get(self, digest, kind):
        data = self.values.get((kind, digest))
        if data is None:
            return SimpleNamespace(ok=False, sha256=digest, bytes=0, stored_bytes=0, body=b"", error="missing")
        return SimpleNamespace(
            ok=True, sha256=digest, bytes=len(data), stored_bytes=len(data), body=data, error=None
        )


class CasResultLifecycleTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.task_id = new_task_id()
        self.cas = FakeCas()
        self.store = ResultStore(self.root / "results", blob_client=self.cas)

    def persist(self, **overrides):
        values = dict(
            task_id=self.task_id,
            attempt=1,
            index=1,
            lane=MAC_CODEX,
            executor="live",
            model="gpt-5.6",
            exit_code=0,
            started_at="2026-08-12T12:00:00Z",
            finished_at="2026-08-12T12:04:00Z",
            prompt_sha256=sha256(b"prompt"),
            stdout=b"stdout\n",
            stderr=b"stderr\n",
            final="durable answer",
            artifacts=[Artifact("reports/a.md", b"artifact\n")],
        )
        values.update(overrides)
        return self.store.persist(**values)

    def test_all_result_and_artifact_bytes_reach_cas_before_persist_returns(self):
        payload = self.persist()
        self.assertEqual([kind for kind, _digest in self.cas.puts].count("result"), 4)
        self.assertEqual([kind for kind, _digest in self.cas.puts].count("artifact"), 1)
        receipt = self.store.run_dir(self.task_id, payload["result_id"]) / "cas-receipt.json"
        self.assertTrue(receipt.is_file())
        self.assertEqual(len(json.loads(receipt.read_text())["published"]), 5)

    def test_crash_mid_publish_retries_same_frozen_result_not_new_poll_output(self):
        failing = FakeCas(fail_after=2)
        first_store = ResultStore(self.root / "retry-results", blob_client=failing)
        self.store = first_store
        with self.assertRaises(AiLinkError):
            self.persist(final="first immutable answer")

        healthy = FakeCas()
        self.store = ResultStore(self.root / "retry-results", blob_client=healthy)
        payload = self.persist(final="different bytes from a later status poll")
        loaded = self.store.load_from_cas(self.task_id, payload)
        self.assertEqual(loaded["final"], "first immutable answer")

    def test_same_result_id_with_a_different_execution_identity_is_a_collision(self):
        self.persist()
        with self.assertRaises(AiLinkError) as raised:
            self.persist(model="different-model")
        self.assertIn("collision", str(raised.exception))

    def test_result_profile_collision_is_symmetric(self):
        self.persist(execution_profile="spark-apply-v1")
        with self.assertRaisesRegex(AiLinkError, "execution profile"):
            self.persist(execution_profile="packet-review")

        second_task = new_task_id()
        self.persist(task_id=second_task, execution_profile="packet-review")
        with self.assertRaisesRegex(AiLinkError, "execution profile"):
            self.persist(task_id=second_task, execution_profile="spark-apply-v1")

    def test_owner_can_retrieve_result_and_artifact_after_local_cache_is_gone(self):
        payload = self.persist()
        directory = self.store.run_dir(self.task_id, payload["result_id"])
        for name in ("stdout.log", "stderr.log", "final.txt", "meta.json"):
            (directory / name).unlink()
        artifact = directory / "artifacts" / "reports" / "a.md"
        artifact.unlink()
        loaded = self.store.load_from_cas(self.task_id, payload)
        self.assertEqual(loaded["final"], "durable answer")
        self.assertEqual(
            self.store.load_artifact_from_cas(self.task_id, payload, "reports/a.md"),
            b"artifact\n",
        )

    def test_large_exact_changed_path_manifest_survives_cas_family_persistence(self):
        paths = [f"ops/marshal/path-{index:04d}.py" for index in range(300)]
        payload = self.persist(
            base_sha="a" * 40,
            result_sha="b" * 40,
            changed_paths=paths,
            tests=[{"command": "targeted", "status": "passed", "detail": "300 paths"}],
        )
        directory = self.store.run_dir(self.task_id, payload["result_id"])
        for name in ("stdout.log", "stderr.log", "final.txt", "meta.json"):
            (directory / name).unlink()
        loaded = self.store.load_from_cas(self.task_id, payload)
        self.assertEqual(loaded["provenance"]["changed_paths"], paths)
        self.assertEqual(loaded["provenance"]["tests"][0]["status"], "passed")

    def test_unrecorded_or_escaping_artifact_name_is_refused(self):
        payload = self.persist()
        for path in ("other.md", "../a.md", "/etc/passwd"):
            with self.assertRaises(AiLinkError):
                self.store.load_artifact_from_cas(self.task_id, payload, path)

    def test_secret_shaped_bytes_are_persisted_without_quarantine(self):
        encoded = base64.b64encode(f"API_KEY={FAKE_SECRET}".encode()).decode()
        userinfo = f"operator:{FAKE_SECRET}"
        family_token = json.dumps(
            {
                "schema_version": 1,
                "kind": "ai-link-task-family",
                "claims": {
                    "capability_id": "ac-" + "1" * 32,
                    "session_nonce": "2" * 64,
                },
                "mac": "3" * 64,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        for index, overrides in enumerate(
            (
                {"final": f"Authorization: Bearer {FAKE_SECRET}"},
                {"final": f"https://{userinfo}@example.invalid/a"},
                {"stdout": b"cookie: sid=secret-cookie-value\n"},
                {"stderr": f"diagnostic {encoded}\n".encode()},
                {"artifacts": [Artifact("report.md", f"TOKEN={FAKE_SECRET}\n".encode())]},
                {"artifacts": [Artifact("auth.json", b"{}\n")]},
                {"artifacts": [Artifact("opaque.bin", b"not an approved format")]},
                {
                    "artifacts": [
                        Artifact("image.png", b"\x89PNG\r\n\x1a\n" + family_token)
                    ]
                },
                {
                    "artifacts": [
                        Artifact(
                            "report.pdf",
                            b"%PDF-1.7\n" + base64.b64encode(family_token),
                        )
                    ]
                },
            ),
            1,
        ):
            with self.subTest(index=index):
                self.persist(index=index, **overrides)
            run_dir = self.store.run_dir(self.task_id, new_result_id(self.task_id, 1, index))
            self.assertFalse((run_dir / "quarantine.json").exists())
            self.assertTrue((run_dir / "meta.json").is_file())
        self.assertTrue(self.cas.puts)

    def test_family_publication_does_not_rescan_content(self):
        from fleet_marshal.results import publishable_secret_findings
        self.assertEqual(publishable_secret_findings(b"TOKEN=fixture-secret-123456"), [])
        self.assertEqual(publishable_secret_findings(b"\x00\xffbinary"), [])

    def test_legacy_quarantine_marker_does_not_block_recovery(self):
        result_id = new_result_id(self.task_id, 1, 1)
        directory = self.store.run_dir(self.task_id, result_id)
        directory.mkdir(parents=True, exist_ok=True)
        marker = directory / "quarantine.json"
        marker.write_text('{"finding_count":11}')
        payload = self.persist(artifacts=[Artifact("result.patch", b"fixture")])
        self.assertEqual(payload["result_id"], result_id)
        self.assertTrue((directory / "meta.json").is_file())
        self.assertTrue(marker.is_file())  # historical evidence, not a gate

    def test_redacted_text_and_signature_checked_binary_are_allowed(self):
        payload = self.persist(
            final="TOKEN=<redacted>; token budget is 42%",
            artifacts=[Artifact("image.png", b"\x89PNG\r\n\x1a\nfixture")],
        )
        self.assertEqual(self.store.load_from_cas(self.task_id, payload)["final"], "TOKEN=<redacted>; token budget is 42%")


class ResultDurabilityTests(TempCase):
    def test_unrecorded_stale_attempt_cannot_poison_the_next_attempt_result_id(self):
        engine = self.engine()
        first = self.claimed(engine, max_attempts=2)
        stale = engine.results.persist(
            task_id=first.task_id,
            attempt=1,
            index=1,
            lane=first.lane,
            executor="fake",
            model="",
            exit_code=70,
            started_at="2026-08-12T12:00:00Z",
            finished_at="2026-08-12T12:01:00Z",
            prompt_sha256=first.packet["prompt_sha256"],
            stdout=b"stale executor bytes\n",
            stderr=b"",
            final="stale unrecorded result",
        )
        # Crash window: CAS/local persistence happened, but no ledger result
        # event did. The authoritative failure therefore cites no result.
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "task_failed",
                first.task_id,
                {
                    "reason": "executor fence changed before ledger append",
                    "stage": "fence",
                    "exit_code": None,
                    "result_id": None,
                    "attempt": 1,
                },
                "test:fenced-after-cas",
            )
        engine.retry(first.task_id, "owner retries the authoritative failure")
        second = engine.claim(first.lane)
        fresh = engine.results.persist(
            task_id=first.task_id,
            attempt=2,
            index=1,
            lane=first.lane,
            executor="fake",
            model="",
            exit_code=0,
            started_at="2026-08-12T12:02:00Z",
            finished_at="2026-08-12T12:03:00Z",
            prompt_sha256=first.packet["prompt_sha256"],
            stdout=b"fresh executor bytes\n",
            stderr=b"",
            final="fresh result",
        )
        self.assertNotEqual(stale["result_id"], fresh["result_id"])
        self.assertEqual(second.attempt, 2)
        self.assertEqual(engine.results.load(first.task_id, fresh)["final"], "fresh result")

    def test_a_result_is_persisted_before_the_task_is_completed(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        records = [
            record["event"]
            for record in engine.ledger.read_verified()
            if record["task_id"] == claimed.task_id
        ]
        self.assertLess(
            records.index("run_result_recorded"),
            records.index("task_completed"),
            "the durable result must exist before the task is declared complete",
        )

    def test_completion_cannot_cite_a_result_that_was_never_persisted(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(AiLinkError):
                txn.append(
                    "task_completed",
                    claimed.task_id,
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
                    "forged:1",
                )

    def test_reading_a_result_twice_never_re_runs_the_work(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)
        calls_after_run = len(executor.calls)
        first = engine.load_result(claimed.task_id)
        second = engine.load_result(claimed.task_id)
        self.assertEqual(first["final"], second["final"])
        self.assertEqual(len(executor.calls), calls_after_run)
        self.assertEqual(engine.task(claimed.task_id).event_count, engine.task(claimed.task_id).event_count)

    def test_a_failed_run_still_leaves_readable_diagnostics(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        # The session ended without a result file: this is a real failure, and
        # what happened is still kept. A live session without a file is merely
        # running and must not fabricate a failure.
        outcome = engine.execute(claimed.task_id, self.coordinator_executor(active=False))
        self.assertEqual(outcome.status, "failed")
        stored = engine.load_result(claimed.task_id)
        self.assertIn("ended without writing", stored["final"])
        endpoint = LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]
        self.assertIn(Path(INSTALLED_TRANSPORTS[endpoint].wrapper).name, stored["stdout"])
        self.assertEqual(engine.task(claimed.task_id).failure["result_id"], stored["result_id"])

    def test_secret_shaped_provider_output_completes_without_owner_question(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(
            claimed,
            report=f"Authorization: Bearer {FAKE_SECRET}",
        )
        outcome = engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(outcome.status, "completed")
        state = engine.task(claimed.task_id)
        self.assertTrue(state.results)
        self.assertIsNotNone(state.result)
        self.assertEqual(state.open_questions(), [])


class ReceiptTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.writer = ReceiptWriter(self.root / "receipt.key")

    def signed(self, **overrides):
        request = self.writer.request(EXAMPLE_WORKER, ["heavy", "--", "npm test"], b"tree-hash")
        values = dict(
            started_at="2026-08-12T12:00:00Z",
            finished_at="2026-08-12T12:09:00Z",
            exit_code=0,
            output=b"all tests passed\n",
        )
        values.update(overrides)
        return request, self.writer.sign(request, **values)

    def test_a_receipt_records_the_command_that_actually_ran(self):
        request, receipt = self.signed()
        self.assertEqual(receipt["argv"], ["heavy", "--", "npm test"])
        self.assertEqual(receipt["worker"], EXAMPLE_WORKER)
        self.assertEqual(receipt["input_sha256"], sha256(b"tree-hash"))
        self.assertEqual(receipt["output_sha256"], sha256(b"all tests passed\n"))
        self.assertEqual(receipt["produced_by"], PRODUCER)
        self.assertTrue(self.writer.verify(receipt))
        self.assertEqual(receipt["challenge_id"], request.challenge_id)

    def test_the_key_is_created_once_with_owner_only_permissions(self):
        self.signed()
        key_path = self.root / "receipt.key"
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
        first = key_path.read_bytes()
        ReceiptWriter(key_path).request("node-b", ["heavy", "status"], b"")
        self.assertEqual(key_path.read_bytes(), first)

    def test_an_edited_receipt_no_longer_verifies(self):
        _request, receipt = self.signed(exit_code=1)
        forged = {**receipt, "exit_code": 0}
        self.assertFalse(self.writer.verify(forged))
        with self.assertRaises(AiLinkError) as raised:
            self.writer.to_payload(forged)
        self.assertIn("self-report, not evidence", str(raised.exception))

    def test_a_receipt_from_another_key_is_rejected(self):
        _request, receipt = self.signed()
        other = ReceiptWriter(self.root / "other.key")
        self.assertFalse(other.verify(receipt))

    def test_an_agent_authored_receipt_is_rejected(self):
        _request, receipt = self.signed()
        invented = {**receipt, "produced_by": "claude-said-so"}
        self.assertFalse(self.writer.verify(invented))

    def test_the_payload_hash_covers_every_signed_field(self):
        _request, receipt = self.signed()
        payload = self.writer.to_payload(receipt)
        unsigned = {key: value for key, value in receipt.items() if key != "mac"}
        self.assertEqual(payload["receipt_sha256"], hash_object(unsigned))


class ReceiptLedgerTests(TempCase):
    def build_task(self, engine):
        lane = next(
            (lane for lane in PROFILE.lanes if lane["agent"] == "worker" and lane["host"] == "auto"),
            None,
        )
        if lane is None:
            self.skipTest("the profile has no automatic worker lane")
        outcome = self.submit(
            engine,
            mode="build",
            prompt="npm test",
            target_agent="worker",
            target_host=lane["host"],
            source_host=COORDINATOR,
            memory_policy="clean",
        )
        engine.approve(outcome.task.task_id, outcome.task.packet_sha256)
        return engine.claim(lane["name"])

    def test_a_build_task_records_a_request_and_a_matching_receipt(self):
        engine = self.engine()
        claimed = self.build_task(engine)
        executor = FakeExecutor(
            responses={
                "probe-workers": CommandOutcome(0, f"{EXAMPLE_WORKER}\n".encode()),
                "heavy-run": CommandOutcome(0, b"120 tests passed\n"),
            }
        )
        outcome = engine.execute(claimed.task_id, executor)
        self.assertEqual(outcome.status, "completed")
        state = engine.task(claimed.task_id)
        self.assertEqual(len(state.receipts), 1)
        receipt = next(iter(state.receipts.values()))
        self.assertEqual(receipt["worker"], "auto")
        self.assertIn("heavy", receipt["argv"])
        self.assertEqual(receipt["exit_code"], 0)
        self.assertEqual(state.result["receipt_ids"], [receipt["challenge_id"]])

    def test_a_replayed_challenge_is_refused(self):
        engine = self.engine()
        claimed = self.build_task(engine)
        executor = FakeExecutor(
            responses={"heavy-run": CommandOutcome(0, b"ok\n")},
        )
        engine.execute(claimed.task_id, executor)
        state = engine.task(claimed.task_id)
        challenge = next(iter(state.receipts))
        payload = engine.receipts.to_payload(state.receipts[challenge])
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(AiLinkError):
                txn.append("worker_receipt_recorded", claimed.task_id, payload, "replay:1")

    def test_a_receipt_without_a_request_is_refused(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        request = engine.receipts.request(EXAMPLE_WORKER, ["heavy", "--", "npm test"], b"x")
        receipt = engine.receipts.sign(
            request,
            started_at="2026-08-12T12:00:00Z",
            finished_at="2026-08-12T12:01:00Z",
            exit_code=0,
            output=b"invented\n",
        )
        payload = engine.receipts.to_payload(receipt)
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "execution_started",
                claimed.task_id,
                {
                    "lease_id": claimed.lease["lease_id"],
                    "executor": "fake",
                    "attempt": 1,
                    "plan_sha256": "0" * 64,
                },
                "start:1",
            )
            with self.assertRaises(AiLinkError) as raised:
                txn.append("worker_receipt_recorded", claimed.task_id, payload, "invented:1")
        self.assertIn("without a recorded request", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
