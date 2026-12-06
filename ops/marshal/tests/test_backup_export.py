from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import base64
import contextlib
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


if not (Path(__file__).resolve().parents[1] / "fleet_marshal" / "private" / "backup").is_dir():
    # The backup implementation is an optional installation extension.
    raise unittest.SkipTest("the optional AI-Link backup integration is not installed")
SCRIPT = Path(__file__).resolve().parents[1] / "install" / "backup-export.py"
SPEC = importlib.util.spec_from_file_location("fleet_marshal_backup_export", SCRIPT)
assert SPEC and SPEC.loader
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


class BackupExportTests(unittest.TestCase):
    def test_backup_snapshot_and_blob_copy_fence_concurrent_gc(self):
        from fleet_marshal.blobstore import BlobStore
        from fleet_marshal.results import _GcProjection, gc_accepted_results

        BlobStore(self.sources["blobstore"])

        entered, release, gc_finished = threading.Event(), threading.Event(), threading.Event()
        errors = []
        original = backup._sqlite_online_backup

        def paused(target):
            entered.set()
            if not release.wait(3):
                raise RuntimeError("snapshot pause timed out")
            original(target)

        def exporter():
            try:
                backup.export({"destination": self.destination / "gc-fence", "keep": 2})
            except Exception as error:
                errors.append(error)

        def collector():
            try:
                with mock.patch("fleet_marshal.results._gc_authority_snapshot", return_value=_GcProjection()):
                    gc_accepted_results(
                        self.control, backup.RESULT_ROOTS, self.sources["blobstore"], execute=True
                    )
            except Exception as error:
                errors.append(error)
            finally:
                gc_finished.set()

        with mock.patch.object(backup, "_sqlite_online_backup", side_effect=paused):
            writer = threading.Thread(target=exporter)
            writer.start()
            self.assertTrue(entered.wait(2))
            cleaner = threading.Thread(target=collector)
            cleaner.start()
            self.assertFalse(gc_finished.wait(0.1))
            release.set()
            writer.join(4)
            cleaner.join(4)
        self.assertTrue(gc_finished.is_set())
        self.assertEqual(errors, [])

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.control = self.root / "control.sqlite3"
        with contextlib.closing(sqlite3.connect(self.control)) as database:
            database.execute("create table facts(value text not null)")
            database.execute("insert into facts values ('durable')")
            database.commit()
        self.sources = {}
        for name in ("blobstore", "owner-rpc", "owner-backend-rpc"):
            directory = self.root / name
            directory.mkdir()
            (directory / f"{name}.bin").write_bytes(name.encode())
            self.sources[name] = directory
        self.destination = self.root / "external" / "ai-link"
        self.destination.mkdir(parents=True)
        self.node_log = self.root / "nodes.jsonl"
        self.node_log.write_text('{"schema_version":1,"seq":1}\n', encoding="utf-8")
        self.authority = self.root / "authority.json"
        self.authority.write_text(json.dumps({
            "schema_version": 1,
            "authority_id": "au-" + "1" * 32,
            "epoch": 7,
            "instance_id": "ai-" + "2" * 32,
            "key_id": "ak-" + "3" * 32,
            "established_at": "2026-08-13T00:00:00Z",
            "reason": "test",
        }) + "\n", encoding="utf-8")
        self.old_signer = self.root / "pro.allowed_signers"
        self.new_signer = self.root / "pro.next.allowed_signers"
        # Public parser fixtures only: no private material and no key generator.
        def signer(byte: int) -> str:
            blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([byte]) * 32
            return f"ai-link-control:pro ssh-ed25519 {base64.b64encode(blob).decode('ascii')}\n"
        self.old_signer.write_text(signer(1), encoding="ascii")
        self.new_signer.write_text(signer(2), encoding="ascii")
        self.inventory = self.root / "inventory.json"
        self.inventory.write_text('{"schema_version":1,"generation":1}\n', encoding="utf-8")
        self.identity_floor = self.root / "node-identity-floor.json"
        self.identity_floor.write_text('{"schema_version":1}\n', encoding="utf-8")
        self.activation_journal = self.root / "inventory-activation.json"
        self.activation_journal.write_text('{"schema_version":1}\n', encoding="utf-8")
        self.original_control, self.original_sources = backup.CONTROL, backup.SOURCES
        self.original_result_roots = backup.RESULT_ROOTS
        self.original_local_seal_root = backup.LOCAL_SEAL_ROOT
        self.original_live_authority_root = backup.LIVE_AUTHORITY_ROOT
        self.original_recovery = (
            backup.NODE_LOG,
            backup.AUTHORITY,
            backup.PUBLIC_SIGNERS,
            backup.INVENTORY,
            backup.IDENTITY_FLOOR,
            backup.ACTIVATION_JOURNAL,
        )
        backup.CONTROL, backup.SOURCES = self.control, self.sources
        backup.RESULT_ROOTS = (self.root / "runner-results", self.root / "owner-results")
        for result_root in backup.RESULT_ROOTS:
            result_root.mkdir()
        backup.NODE_LOG, backup.AUTHORITY = self.node_log, self.authority
        backup.PUBLIC_SIGNERS, backup.INVENTORY = self.old_signer, self.inventory
        backup.IDENTITY_FLOOR = self.identity_floor
        backup.ACTIVATION_JOURNAL = self.activation_journal
        backup.LOCAL_SEAL_ROOT = self.root / "local-seal"
        backup.LIVE_AUTHORITY_ROOT = self.root / "live-authority"
        self.addCleanup(self.restore_globals)
        self.addCleanup(self.temp.cleanup)

    def restore_globals(self) -> None:
        backup.CONTROL, backup.SOURCES = self.original_control, self.original_sources
        backup.RESULT_ROOTS = self.original_result_roots
        backup.LOCAL_SEAL_ROOT = self.original_local_seal_root
        backup.LIVE_AUTHORITY_ROOT = self.original_live_authority_root
        (
            backup.NODE_LOG,
            backup.AUTHORITY,
            backup.PUBLIC_SIGNERS,
            backup.INVENTORY,
            backup.IDENTITY_FLOOR,
            backup.ACTIVATION_JOURNAL,
        ) = self.original_recovery

    @staticmethod
    def rewrite_manifest(snapshot: Path, mutate) -> None:
        path = snapshot / "manifest.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        mutate(value)
        path.write_bytes(backup.canonical_json(value))

    def test_export_is_exact_verified_and_restores_only_to_a_new_directory(self) -> None:
        snapshot = backup.export({"destination": self.destination / "exact", "keep": 2})
        manifest = backup.verify(snapshot)
        self.assertIn("/var/lib/ai-link-owner/ingress.key", manifest["excludes"])
        self.assertIn("ChatGPT/Codex provider credentials and local CLI state", manifest["excludes"])
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["binding"]["authority_epoch"], 7)
        self.assertEqual(
            manifest["binding"]["store"]["control_sha256"],
            backup.digest(snapshot / "control.sqlite3"),
        )
        self.assertEqual(
            manifest["binding"]["identity_floor_sha256"],
            backup.digest(snapshot / "recovery/node-identity-floor.json"),
        )
        self.assertTrue(all(item["mode"] == "0600" for item in manifest["files"]))
        self.assertTrue(all(item["mode"] == "0700" for item in manifest["directories"]))
        self.assertTrue(any(item["path"].startswith("blobstore/") for item in manifest["files"]))
        with contextlib.closing(sqlite3.connect(snapshot / "control.sqlite3")) as database:
            self.assertEqual(database.execute("select value from facts").fetchone()[0], "durable")

        recovery = self.root / "recovery"
        backup.restore(
            snapshot, recovery,
            new_key_id="ak-" + "4" * 32,
            new_instance_id="ai-" + "5" * 32,
            new_public_signers=self.new_signer,
        )
        fence = json.loads((recovery / "recovery/restore-fence.json").read_text())
        next_authority = json.loads((recovery / "recovery/authority.next.json").read_text())
        self.assertFalse(fence["served"])
        self.assertEqual(fence["epoch"], 8)
        self.assertFalse(fence["private_signing_identity_included"])
        self.assertRegex(fence["source_snapshot_manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(next_authority["key_id"], "ak-" + "4" * 32)
        self.assertEqual(next_authority["instance_id"], "ai-" + "5" * 32)
        self.assertEqual((recovery / "recovery/nodes.jsonl").read_bytes(), self.node_log.read_bytes())
        self.assertEqual(
            (recovery / "recovery/node-identity-floor.json").read_bytes(),
            self.identity_floor.read_bytes(),
        )
        self.assertEqual(
            (recovery / "recovery/inventory-activation.json").read_bytes(),
            self.activation_journal.read_bytes(),
        )
        backup.verify(recovery)
        with self.assertRaisesRegex(backup.BackupError, "absent or an exact empty"):
            backup.restore(
                snapshot, recovery,
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=self.new_signer,
            )

    def test_tampered_or_unmanifested_bytes_are_refused(self) -> None:
        snapshot = backup.export({"destination": self.destination / "links", "keep": 2})
        (snapshot / "blobstore" / "blobstore.bin").write_bytes(b"tampered")
        with self.assertRaisesRegex(backup.BackupError, "exact bytes"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "mixed", "keep": 2})
        (snapshot / "undeclared").write_bytes(b"surprise")
        with self.assertRaisesRegex(backup.BackupError, "exact bytes"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "truncated", "keep": 2})
        (snapshot / "control.sqlite3").write_bytes(b"truncated")
        with self.assertRaisesRegex(backup.BackupError, "exact bytes"):
            backup.verify(snapshot)

    def test_verify_refuses_symlink_hardlink_and_mixed_generation_binding(self) -> None:
        snapshot = backup.export({"destination": self.destination / "symlink", "keep": 2})
        victim = snapshot / "blobstore" / "blobstore.bin"
        victim.unlink()
        victim.symlink_to(self.root / "outside")
        with self.assertRaisesRegex(backup.BackupError, "unsafe"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "hardlink", "keep": 2})
        victim = snapshot / "blobstore" / "blobstore.bin"
        os.link(victim, snapshot / "blobstore" / "second-link")
        with self.assertRaisesRegex(backup.BackupError, "unsafe|hardlinked|exact bytes"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "binding", "keep": 2})
        self.rewrite_manifest(
            snapshot,
            lambda manifest: manifest["binding"].__setitem__("authority_epoch", 99),
        )
        with self.assertRaisesRegex(backup.BackupError, "binding"):
            backup.verify(snapshot)

    def test_manifest_is_canonical_bounded_and_refuses_malicious_shapes(self) -> None:
        snapshot = backup.export({"destination": self.destination / "canonical", "keep": 2})
        manifest_path = snapshot / "manifest.json"
        manifest_path.write_bytes(manifest_path.read_bytes() + b" ")
        with self.assertRaisesRegex(backup.BackupError, "canonical"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "shape", "keep": 2})
        self.rewrite_manifest(snapshot, lambda value: value.__setitem__("files", [None]))
        with self.assertRaisesRegex(backup.BackupError, "entry|inventory"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "bound", "keep": 2})
        size = (snapshot / "manifest.json").stat().st_size
        with mock.patch.object(backup, "MAX_MANIFEST_BYTES", size - 1):
            with self.assertRaisesRegex(backup.BackupError, "bound"):
                backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "duplicate", "keep": 2})
        path = snapshot / "manifest.json"
        path.write_bytes(path.read_bytes().replace(b'"binding":', b'"binding":{},"binding":', 1))
        with self.assertRaisesRegex(backup.BackupError, "duplicate JSON field"):
            backup.verify(snapshot)

    def test_legacy_v1_manifest_remains_exact_and_version_bound(self) -> None:
        snapshot = backup.export({"destination": self.destination / "legacy-v1", "keep": 2})
        current = backup.verify(snapshot)
        binding = current["binding"]
        legacy = {
            "schema_version": 1,
            "format": "ai-link-dr-export",
            "files": [
                {key: entry[key] for key in ("path", "sha256", "bytes")}
                for entry in current["files"]
            ],
            "total_bytes": current["total_bytes"],
            "binding": {
                "authority_id": binding["authority_id"],
                "authority_instance_id": binding["authority_instance_id"],
                "authority_key_id": binding["authority_key_id"],
                "authority_epoch": binding["authority_epoch"],
                "minimum_restore_epoch": binding["minimum_restore_epoch"],
                "inventory_generation": binding["inventory_generation"],
                "inventory_sha256": binding["inventory_sha256"],
                "store_instance": binding["authority_instance_id"],
            },
            "excludes": list(backup.MANIFEST_EXCLUDES[1]),
        }
        manifest_path = snapshot / "manifest.json"
        manifest_path.write_bytes(backup.canonical_json(legacy))

        # A future v2 exclusion change cannot reinterpret an existing v1.
        versioned = dict(backup.MANIFEST_EXCLUDES)
        versioned[2] = (*versioned[2], "future v2-only exclusion")
        with mock.patch.object(backup, "MANIFEST_EXCLUDES", versioned):
            self.assertEqual(backup.verify(snapshot)["schema_version"], 1)

        legacy["excludes"].append("unversioned exclusion drift")
        manifest_path.write_bytes(backup.canonical_json(legacy))
        with self.assertRaisesRegex(backup.BackupError, "exclusion contract"):
            backup.verify(snapshot)

    def test_rehashed_truncated_sqlite_is_still_refused(self) -> None:
        snapshot = backup.export({"destination": self.destination / "sqlite-shape", "keep": 2})
        control = snapshot / "control.sqlite3"
        original_size = control.stat().st_size
        control.write_bytes(b"not a sqlite database")

        def rehash(value: dict) -> None:
            entry = next(item for item in value["files"] if item["path"] == "control.sqlite3")
            entry["bytes"] = control.stat().st_size
            entry["sha256"] = backup.digest(control)
            value["total_bytes"] += control.stat().st_size - original_size
            value["binding"]["store"] = {
                "control_sha256": backup.digest(control),
                "control_bytes": control.stat().st_size,
            }

        self.rewrite_manifest(snapshot, rehash)
        with self.assertRaisesRegex(backup.BackupError, "SQLite"):
            backup.verify(snapshot)

    def test_exact_tree_refuses_mode_change_and_missing_empty_directory(self) -> None:
        empty = self.sources["owner-rpc"] / "empty-receipt-generation"
        empty.mkdir()
        snapshot = backup.export({"destination": self.destination / "mode", "keep": 2})
        os.chmod(snapshot / "control.sqlite3", 0o644)
        with self.assertRaisesRegex(backup.BackupError, "exact bytes"):
            backup.verify(snapshot)

        snapshot = backup.export({"destination": self.destination / "empty", "keep": 2})
        (snapshot / "owner-rpc/empty-receipt-generation").rmdir()
        with self.assertRaisesRegex(backup.BackupError, "exact bytes"):
            backup.verify(snapshot)

    def test_status_is_explicitly_red_when_external_backup_is_not_configured(self) -> None:
        absent = backup.subprocess.CompletedProcess([], 0, "LoadState=not-found\n", "")
        with mock.patch.object(backup.subprocess, "run", return_value=absent), \
                mock.patch.object(backup, "DR_UNIT_FILE", self.root / "no-dr-unit"):
            result = backup.status(self.root / "missing.json")
        self.assertFalse(result["configured"])
        self.assertFalse(result["external_backed_up"])
        self.assertIn("not configured", result["error"])

    def _dr_journal(self, *messages, age_seconds=3600, unit_result="success"):
        now = backup.datetime.now(backup.timezone.utc).timestamp()
        snapshot = "snapshot-" + backup.datetime.fromtimestamp(
            now - age_seconds, backup.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        valid = {"remote_verified": True, "transferred": True, "snapshot": snapshot,
                 "total_bytes": 42, "ciphertext_bytes": 23,
                 "manifest_sha256": "a" * 64, "sha256": "b" * 64}
        entries = []
        for offset, message in enumerate(messages):
            entry = {"_SYSTEMD_UNIT": backup.DR_UNIT, "_TRANSPORT": "stdout",
                     "_COMM": "python3", "_EXE": "/usr/bin/python3.13",
                     "_CMDLINE": backup.DR_COMMAND,
                     "__REALTIME_TIMESTAMP": str(int((now - age_seconds + offset) * 1_000_000)),
                     "MESSAGE": json.dumps(valid) if message == "success" else message}
            entries.append(json.dumps(entry))
        unit = backup.subprocess.CompletedProcess([], 0,
            f"LoadState=loaded\nResult={unit_result}\nActiveState=inactive\n", "")
        journal = backup.subprocess.CompletedProcess([], 0, "\n".join(entries), "")
        return snapshot, [unit, journal]

    def test_dr_status_fresh_success_and_last_failure_are_distinct(self) -> None:
        snapshot, replies = self._dr_journal("success")
        with mock.patch.object(backup.subprocess, "run", side_effect=replies):
            fresh = backup.status(self.root / "missing.json")
        self.assertEqual(fresh["state"], "fresh")
        self.assertTrue(fresh["external_backed_up"])
        self.assertEqual(fresh["latest"], snapshot)
        snapshot, replies = self._dr_journal("success", "ai-link-dr-sync: rsync failed",
                                             unit_result="exit-code")
        with mock.patch.object(backup.subprocess, "run", side_effect=replies) as run:
            result = backup.status(self.root / "missing.json")
        self.assertEqual(result["state"], "degraded")
        self.assertTrue(result["external_backed_up"])
        self.assertTrue(result["last_attempt_failed"])
        self.assertEqual(result["latest"], snapshot)
        self.assertEqual(result["manifest_sha256"], "a" * 64)
        self.assertEqual([call.kwargs["timeout"] for call in run.call_args_list], [2, 5])

    def test_dr_status_stale_and_failure_without_success(self) -> None:
        _, replies = self._dr_journal("success", age_seconds=40 * 3600)
        with mock.patch.object(backup.subprocess, "run", side_effect=replies):
            stale = backup.status(self.root / "missing.json")
        self.assertEqual(stale["state"], "stale")
        self.assertFalse(stale["external_backed_up"])
        _, replies = self._dr_journal("ai-link-dr-sync: failed", unit_result="exit-code")
        with mock.patch.object(backup.subprocess, "run", side_effect=replies), \
                mock.patch.object(backup.os, "geteuid", return_value=0):
            failed = backup.status(self.root / "missing.json")
        self.assertEqual(failed["state"], "failed")
        self.assertFalse(failed["external_backed_up"])

    def test_dr_status_rejects_malformed_and_systemd_descriptive_logs(self) -> None:
        _, replies = self._dr_journal('{"remote_verified": true')
        with mock.patch.object(backup.subprocess, "run", side_effect=replies):
            malformed = backup.status(self.root / "missing.json")
        self.assertEqual(malformed["state"], "unknown")
        self.assertIsNone(malformed["external_backed_up"])
        _, replies = self._dr_journal("success")
        entry = json.loads(replies[1].stdout)
        entry["_CMDLINE"] = "/usr/bin/python3 /tmp/other.py"
        replies[1].stdout = json.dumps(entry)
        with mock.patch.object(backup.subprocess, "run", side_effect=replies), \
                mock.patch.object(backup.os, "geteuid", return_value=0):
            ignored = backup.status(self.root / "missing.json")
        self.assertEqual(ignored["state"], "no-success")

    def test_dr_status_readonly_journal_denial_is_unknown(self) -> None:
        _, replies = self._dr_journal("success")
        replies[1] = backup.subprocess.CompletedProcess([], 1, "", "permission denied")
        with mock.patch.object(backup.subprocess, "run", side_effect=replies), \
                mock.patch.object(backup.os, "geteuid", return_value=1000):
            result = backup.status(self.root / "missing.json")
        self.assertEqual(result["state"], "unknown")
        self.assertIsNone(result["external_backed_up"])

    def test_export_refuses_inventory_without_its_monotonic_floor(self) -> None:
        self.identity_floor.unlink()
        with self.assertRaisesRegex(backup.BackupError, "must both exist"):
            backup.export({"destination": self.destination, "keep": 2})

    def test_export_refuses_symlink_and_hardlink_sources(self) -> None:
        victim = self.sources["blobstore"] / "blobstore.bin"
        outside = self.root / "provider-secret"
        outside.write_bytes(b"must-not-cross-allowlist")
        victim.unlink()
        victim.symlink_to(outside)
        with self.assertRaisesRegex(backup.BackupError, "symlink|non-regular"):
            backup.export({"destination": self.destination / "source-symlink", "keep": 2})

        victim.unlink()
        os.link(outside, victim)
        with self.assertRaisesRegex(backup.BackupError, "hardlinked"):
            backup.export({"destination": self.destination / "source-hardlink", "keep": 2})

    def test_export_refuses_source_changed_during_descriptor_copy(self) -> None:
        victim = self.sources["blobstore"] / "blobstore.bin"
        original_copy = backup.copy_private

        def raced_copy(descriptor: int, target: Path, before: os.stat_result) -> None:
            if target.name == victim.name:
                victim.write_bytes(b"same-size-race")
            original_copy(descriptor, target, before)

        with mock.patch.object(backup, "copy_private", side_effect=raced_copy):
            with self.assertRaisesRegex(backup.BackupError, "changed"):
                backup.export({"destination": self.destination / "source-race", "keep": 2})

    def test_export_refuses_authority_rotation_during_snapshot(self) -> None:
        original_copy = backup.copy_recovery_authority

        def rotated_authority(staged: Path, authority_data: bytes | None = None) -> None:
            original_copy(staged, authority_data)
            value = json.loads(self.authority.read_text(encoding="utf-8"))
            value["epoch"] += 1
            self.authority.write_text(json.dumps(value) + "\n", encoding="utf-8")

        with mock.patch.object(
            backup, "copy_recovery_authority", side_effect=rotated_authority
        ):
            with self.assertRaisesRegex(backup.BackupError, "authority identity changed"):
                backup.export({"destination": self.destination / "authority-race", "keep": 2})

    def test_export_destination_cannot_overlap_an_allowlisted_source(self) -> None:
        destination = self.sources["blobstore"] / "recursive-backup"
        with self.assertRaisesRegex(backup.BackupError, "overlap"):
            backup.export({"destination": destination, "keep": 2})
        self.assertFalse(destination.exists())

    def test_manifest_never_names_ingress_or_ssh_secret_material(self) -> None:
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        paths = [item["path"] for item in backup.verify(snapshot)["files"]]
        self.assertFalse(any("ingress.key" in path for path in paths))
        self.assertFalse(any("authorized_keys" in path for path in paths))
        self.assertFalse(any("remote-signing-keys" in path for path in paths))
        self.assertIn("recovery/nodes.jsonl", paths)
        self.assertIn("recovery/authority.json", paths)
        self.assertIn("recovery/node-identity-floor.json", paths)
        self.assertIn("recovery/inventory-activation.json", paths)
        self.assertIn("recovery/public-signers/pro.allowed_signers", paths)

    def test_local_seal_is_transport_free_idempotent_and_retained(self) -> None:
        first = backup.seal(keep=2)
        second = backup.seal(keep=2)
        self.assertNotEqual(first, second)
        self.assertEqual(len(list(backup.LOCAL_SEAL_ROOT.glob("snapshot-*"))), 2)
        third = backup.seal(keep=2)
        kept = sorted(backup.LOCAL_SEAL_ROOT.glob("snapshot-*"))
        self.assertEqual(len(kept), 2)
        self.assertIn(third, kept)
        for item in kept:
            backup.verify(item)
        with self.assertRaisesRegex(backup.BackupError, "fixed"):
            backup.seal(self.root / "not-transport", keep=2)

    def test_retention_removes_corrupt_reserved_snapshot_only_after_publication(self) -> None:
        first = backup.seal(keep=2)
        backup.seal(keep=2)
        (first / "control.sqlite3").write_bytes(b"corrupt")
        outside = self.root / "outside-retention"
        outside.mkdir()
        (outside / "must-survive").write_text("safe", encoding="utf-8")
        malicious = backup.LOCAL_SEAL_ROOT / "snapshot-00000000T000000.000000Z"
        malicious.symlink_to(outside, target_is_directory=True)
        latest = backup.seal(keep=2)
        kept = sorted(backup.LOCAL_SEAL_ROOT.glob("snapshot-*"))
        self.assertEqual(len(kept), 2)
        self.assertNotIn(first, kept)
        self.assertIn(latest, kept)
        self.assertFalse(malicious.exists())
        self.assertEqual((outside / "must-survive").read_text(), "safe")
        for snapshot in kept:
            backup.verify(snapshot)

    def test_export_crash_before_publication_is_clean_and_retryable(self) -> None:
        os.environ["AI_LINK_BACKUP_TEST_FAIL_AFTER"] = "export-stage"
        try:
            with self.assertRaisesRegex(backup.BackupError, "injected export failure"):
                backup.export({"destination": self.destination, "keep": 2})
        finally:
            os.environ.pop("AI_LINK_BACKUP_TEST_FAIL_AFTER", None)
        self.assertEqual(
            [path for path in self.destination.iterdir() if path.name != ".ai-link-export.lock"],
            [],
        )
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        backup.verify(snapshot)

    def test_retry_removes_private_stage_left_by_hard_crash(self) -> None:
        stale = self.destination / ".ai-link-export-dead-process"
        stale.mkdir(mode=0o700)
        (stale / "partial").write_bytes(b"partial")
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        self.assertFalse(stale.exists())
        backup.verify(snapshot)

    def test_rename_failure_leaves_no_publication_and_retry_succeeds(self) -> None:
        original_replace = backup.os.replace

        def failed_publication(source, destination) -> None:
            if Path(source).name.startswith(".ai-link-export-"):
                raise OSError("injected rename failure")
            original_replace(source, destination)

        with mock.patch.object(backup.os, "replace", side_effect=failed_publication):
            with self.assertRaisesRegex(OSError, "rename failure"):
                backup.export({"destination": self.destination, "keep": 2})
        self.assertEqual(list(self.destination.glob("snapshot-*")), [])
        self.assertEqual(list(self.destination.glob(".ai-link-export-*")), [])
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        backup.verify(snapshot)

    def test_short_writes_are_completed_and_publish_is_fsynced_before_rename(self) -> None:
        original_write = backup.os.write

        def short_write(descriptor: int, data: bytes) -> int:
            return original_write(descriptor, data[:3])

        events: list[str] = []
        original_tree_sync = backup.fsync_tree
        original_replace = backup.os.replace
        original_directory_sync = backup.fsync_directory

        def tree_sync(path: Path) -> None:
            events.append("tree-fsync")
            original_tree_sync(path)

        def replace(source, destination) -> None:
            if Path(source).name.startswith(".ai-link-export-"):
                events.append("rename")
            original_replace(source, destination)

        def directory_sync(path: Path) -> None:
            if path == self.destination:
                events.append("parent-fsync")
            original_directory_sync(path)

        with mock.patch.object(backup.os, "write", side_effect=short_write), mock.patch.object(
            backup, "fsync_tree", side_effect=tree_sync
        ), mock.patch.object(backup.os, "replace", side_effect=replace), mock.patch.object(
            backup, "fsync_directory", side_effect=directory_sync
        ):
            snapshot = backup.export({"destination": self.destination, "keep": 2})
        backup.verify(snapshot)
        self.assertLess(events.index("tree-fsync"), events.index("rename"))
        self.assertLess(events.index("rename"), events.index("parent-fsync"))

    def test_sqlite_online_backup_includes_committed_wal_generation(self) -> None:
        with contextlib.closing(sqlite3.connect(self.control)) as writer:
            writer.execute("pragma journal_mode=WAL")
            writer.execute("insert into facts values ('committed-in-wal')")
            writer.commit()
            self.assertTrue(Path(f"{self.control}-wal").exists())
            self.assertGreater(Path(f"{self.control}-wal").stat().st_size, 0)
            snapshot = backup.export({"destination": self.destination / "wal", "keep": 2})
        with contextlib.closing(sqlite3.connect(snapshot / "control.sqlite3")) as restored:
            self.assertEqual(
                restored.execute("select value from facts order by rowid").fetchall(),
                [("durable",), ("committed-in-wal",)],
            )
            self.assertEqual(restored.execute("pragma integrity_check").fetchone()[0], "ok")

    def test_sqlite_backup_refuses_an_unproved_named_connection(self) -> None:
        target = self.root / "unproved-control.sqlite3"
        with mock.patch.object(
            backup, "_sqlite_connection_uses_checked_inode", return_value=False
        ):
            with self.assertRaisesRegex(backup.BackupError, "not bound to the checked"):
                backup._sqlite_online_backup(target)

    def test_external_unit_is_root_private_and_not_enabled_by_the_package(self) -> None:
        unit = (SCRIPT.parent / "ai-link-external-backup.service").read_text(encoding="utf-8")
        timer = (SCRIPT.parent / "ai-link-external-backup.timer").read_text(encoding="utf-8")
        installer = (SCRIPT.parent / "install-ai-link-control").read_text(encoding="utf-8")
        extension = (SCRIPT.parent / "private/coordinator-extension.sh").read_text(encoding="utf-8")
        self.assertIn("User=root", unit)
        self.assertIn("UMask=0077", unit)
        self.assertIn("PrivateNetwork=true", unit)
        self.assertIn("ai-link-backup export", unit)
        self.assertIn("Unit=ai-link-external-backup.service", timer)
        for body in (installer, extension):
            self.assertNotIn("enable --now ai-link-external-backup.timer", body)

    def test_restore_refuses_unrotated_identity_and_live_or_nonempty_target(self) -> None:
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        with self.assertRaisesRegex(backup.BackupError, "must be rotated"):
            backup.restore(
                snapshot, self.root / "recovery",
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=self.old_signer,
            )
        same_key_new_comment = self.root / "same-key-new-comment.allowed_signers"
        same_key_new_comment.write_text(
            self.old_signer.read_text(encoding="ascii").rstrip()
            + " changed-presentation-only\n",
            encoding="ascii",
        )
        with self.assertRaisesRegex(backup.BackupError, "must be rotated"):
            backup.restore(
                snapshot, self.root / "recovery-comment",
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=same_key_new_comment,
            )
        with self.assertRaisesRegex(backup.BackupError, "new well-formed"):
            backup.restore(
                snapshot, self.root / "same-instance",
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "2" * 32,
                new_public_signers=self.new_signer,
            )
        target = self.root / "nonempty"
        target.mkdir()
        (target / "control.sqlite3-wal").write_text("live")
        with self.assertRaises(backup.BackupError):
            backup.restore(
                snapshot, target,
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=self.new_signer,
            )
        backup.LIVE_AUTHORITY_ROOT.mkdir()
        with self.assertRaisesRegex(backup.BackupError, "live durable root"):
            backup.restore(
                snapshot, backup.LIVE_AUTHORITY_ROOT / "recovery",
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=self.new_signer,
            )
        with self.assertRaisesRegex(backup.BackupError, "source snapshot"):
            backup.restore(
                snapshot, snapshot / "recursive-recovery",
                new_key_id="ak-" + "4" * 32,
                new_instance_id="ai-" + "5" * 32,
                new_public_signers=self.new_signer,
            )

    def test_restore_failure_rolls_back_absent_and_empty_targets(self) -> None:
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        for existed, point in ((False, "stage"), (True, "activate")):
            target = self.root / f"rollback-{point}"
            if existed:
                target.mkdir(mode=0o700)
            os.environ["AI_LINK_BACKUP_TEST_FAIL_AFTER"] = point
            try:
                with self.assertRaisesRegex(backup.BackupError, "injected restore failure"):
                    backup.restore(
                        snapshot, target,
                        new_key_id="ak-" + "4" * 32,
                        new_instance_id="ai-" + "5" * 32,
                        new_public_signers=self.new_signer,
                    )
            finally:
                os.environ.pop("AI_LINK_BACKUP_TEST_FAIL_AFTER", None)
            self.assertEqual(target.exists(), existed)
            if existed:
                self.assertEqual(list(target.iterdir()), [])
            self.assertFalse(any(self.root.glob(f".{target.name}.restore-stage-*")))

    def test_failed_restore_never_deletes_a_competing_completed_target(self) -> None:
        snapshot = backup.export({"destination": self.destination, "keep": 2})
        target = self.root / "winner"

        def competing_copy(_source: Path, _staged: Path) -> None:
            target.mkdir(mode=0o700)
            (target / "winner-marker").write_text("complete", encoding="utf-8")
            raise backup.BackupError("simulated losing restore")

        with mock.patch.object(backup, "copy_tree", side_effect=competing_copy):
            with self.assertRaisesRegex(backup.BackupError, "losing restore"):
                backup.restore(
                    snapshot, target,
                    new_key_id="ak-" + "4" * 32,
                    new_instance_id="ai-" + "5" * 32,
                    new_public_signers=self.new_signer,
                )
        self.assertEqual((target / "winner-marker").read_text(), "complete")


if __name__ == "__main__":
    unittest.main()
