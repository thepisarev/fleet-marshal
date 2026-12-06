"""Count-based retention of local coordinator copies and the operational off switch."""
import json
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from . import test_backup_export as export_tests
from . import test_control_backup as control_tests
from . import test_dr_sync as sync_tests


class BackupRetentionTests(unittest.TestCase):
    def test_control_keeps_three_snapshots_across_gaps(self):
        fixture = control_tests.ControlBackupHelperTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for day in ("20260101", "20260615", "20260810", "20260811"):
            (fixture.backups / f"control-{day}.sqlite3").write_bytes(b"copy")
        symlink = fixture.backups / "control-20260812.sqlite3"
        symlink.symlink_to(fixture.store)
        invalid = fixture.backups / "control-20260231.sqlite3"
        invalid.touch()
        now = datetime(2026, 8, 13, tzinfo=timezone.utc)
        flag = fixture.root / "disable-retention"
        flag.touch()
        with patch("fleet_marshal.retention.DISABLE_FLAG", flag):
            self.assertEqual(control_tests.helper.backup(
                fixture.store, fixture.backups, now=now)["pruned"], [])
        result = control_tests.helper.backup(fixture.store, fixture.backups, now=now)
        self.assertEqual(result["pruned"], ["control-20260101.sqlite3", "control-20260615.sqlite3"])
        self.assertTrue(symlink.is_symlink())
        self.assertTrue(invalid.exists())
        for day in ("20260810", "20260811", "20260813"):
            self.assertTrue((fixture.backups / f"control-{day}.sqlite3").is_file())

    def test_local_seal_keeps_one_complete_snapshot(self):
        fixture = export_tests.BackupExportTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        backup = export_tests.backup
        first = backup.seal()
        flag = fixture.root / "disable-retention"
        flag.touch()
        with patch("fleet_marshal.retention.DISABLE_FLAG", flag):
            second = backup.seal()
        self.assertTrue(first.exists() and second.exists())
        with patch.dict(os.environ, AI_LINK_BACKUP_TEST_FAIL_AFTER="export-stage"):
            with self.assertRaises(backup.BackupError):
                backup.seal()
        self.assertTrue(first.exists() and second.exists())
        latest = backup.seal()
        self.assertEqual(list(backup.LOCAL_SEAL_ROOT.glob("snapshot-*")), [latest])
        self.assertTrue(backup.verify(latest)["files"])

    def test_disabled_gc_does_not_interrupt_transfer(self):
        fixture = sync_tests.DrSyncTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        sync = sync_tests.sync
        responses = [{"snapshot": str(fixture.source)}, {"total_bytes": 123}]
        flag = fixture.root / "disable-retention"
        flag.touch()
        with patch("fleet_marshal.retention.DISABLE_FLAG", flag), \
                patch.object(sync, "cleanup") as cleanup, \
                patch.object(sync, "run_json", side_effect=responses) as backup, \
                patch.object(sync.subprocess, "run") as rsync:
            rsync.return_value.stderr = json.dumps({
                "verified": True, "snapshot": fixture.source.name, "total_bytes": 123,
                "manifest_sha256": fixture.manifest_sha256, "ciphertext_bytes": 100,
                "sha256": "a" * 64,
            })
            self.assertTrue(sync.transfer()["remote_verified"])
        cleanup.assert_not_called()
        self.assertEqual(backup.call_args_list[0].args[0], [sync.BACKUP, "seal"])
        self.assertEqual(rsync.call_args.args[0][-2], str(fixture.source))
