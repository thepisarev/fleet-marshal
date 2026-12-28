from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PACKAGE_ROOT / "install" / "control-backup.py"
UNIT = PACKAGE_ROOT / "install" / "ai-link-control-backup.service"
INSTALLER = PACKAGE_ROOT / "install" / "install-ai-link-control"
if not (PACKAGE_ROOT / "fleet_marshal" / "private" / "backup").is_dir():
    # The backup implementation is an optional installation extension; a tree
    # without it (the public export) has nothing here to test.
    raise unittest.SkipTest("the optional AI-Link backup integration is not installed")
SPEC = importlib.util.spec_from_file_location("fleet_marshal_control_backup", SCRIPT)
assert SPEC and SPEC.loader
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


class ControlBackupHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = self.root / "control.sqlite3"
        self.backups = self.root / "backups"
        self.backups.mkdir()
        with sqlite3.connect(self.store) as database:
            database.execute("create table facts(value text not null)")
            database.execute("insert into facts values ('durable')")
            database.commit()
        self.addCleanup(self.temp.cleanup)

    def test_backup_uses_the_online_api_and_is_readable(self) -> None:
        now = datetime(2026, 8, 13, tzinfo=timezone.utc)
        result = helper.backup(self.store, self.backups, now=now)
        destination = self.backups / "control-20260813.sqlite3"
        self.assertEqual(Path(result["destination"]), destination)
        self.assertGreater(result["bytes"], 0)
        self.assertEqual(result["pruned"], [])
        with sqlite3.connect(destination) as database:
            self.assertEqual(
                database.execute("select value from facts").fetchone()[0], "durable"
            )
        leftovers = [
            path.name
            for path in self.backups.iterdir()
            if path.name.endswith(("-wal", "-shm")) or ".tmp" in path.name
        ]
        self.assertEqual(leftovers, [])

    def test_backup_is_consistent_under_a_live_writer(self) -> None:
        now = datetime(2026, 8, 13, tzinfo=timezone.utc)
        writer = sqlite3.connect(self.store)
        writer.execute("insert into facts values ('live')")
        writer.commit()
        result = helper.backup(self.store, self.backups, now=now)
        writer.execute("insert into facts values ('after')")
        writer.commit()
        writer.close()
        with sqlite3.connect(result["destination"]) as database:
            values = {row[0] for row in database.execute("select value from facts")}
        self.assertEqual(values, {"durable", "live"})

    def test_missing_or_symlink_store_is_a_loud_failure(self) -> None:
        missing = self.root / "absent.sqlite3"
        with self.assertRaisesRegex(helper.BackupError, "absent or unsafe"):
            helper.backup(missing, self.backups)
        linked = self.root / "linked.sqlite3"
        linked.symlink_to(self.store)
        with self.assertRaisesRegex(helper.BackupError, "absent or unsafe"):
            helper.backup(linked, self.backups)

    def test_old_dated_copies_are_pruned_and_today_is_kept(self) -> None:
        (self.backups / "control-20260701.sqlite3").write_bytes(b"old")
        (self.backups / "control-20260812.sqlite3").write_bytes(b"recent")
        (self.backups / "notes.txt").write_text("leave me", encoding="utf-8")
        now = datetime(2026, 8, 13, tzinfo=timezone.utc)
        result = helper.backup(self.store, self.backups, keep_days=14, now=now)
        names = {path.name for path in self.backups.iterdir()}
        self.assertIn("control-20260813.sqlite3", names)
        self.assertIn("control-20260812.sqlite3", names)
        self.assertIn("notes.txt", names)
        self.assertNotIn("control-20260701.sqlite3", names)
        self.assertEqual(result["pruned"], ["control-20260701.sqlite3"])

    def test_cli_prints_json_and_does_not_need_the_sqlite3_binary(self) -> None:
        process = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--store",
                str(self.store),
                "--destination-dir",
                str(self.backups),
                "--now",
                "2026-08-13",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        payload = json.loads(process.stdout)
        self.assertTrue(Path(payload["destination"]).is_file())
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('subprocess', source)
        self.assertNotRegex(source, r'(?m)^\s*(os\.system|os\.execv|os\.spawn)')


class ControlBackupUnitTests(unittest.TestCase):
    def test_the_unit_runs_the_python_helper_and_not_the_sqlite3_cli(self) -> None:
        unit = UNIT.read_text(encoding="utf-8")
        self.assertIn(
            "ExecStart=/usr/bin/python3 /usr/local/libexec/ai-link/ai-link-control-backup",
            unit,
        )
        self.assertNotRegex(unit, r"(?m)^ExecStart=/usr/bin/sqlite3")
        self.assertNotIn("cp /var/lib/ai-link/control.sqlite3", unit)
        self.assertNotIn("ExecStartPost", unit)
        self.assertIn("User=ai-link-control", unit)
        installer = INSTALLER.read_text(encoding="utf-8")
        extension = (INSTALLER.parent / "private/coordinator-extension.sh").read_text(encoding="utf-8")
        self.assertIn("  install_private_backup", installer)
        self.assertIn(
            'activate_file "$here/control-backup.py" "$libexec_dir/ai-link-control-backup" root root 0755 python',
            extension,
        )


class CompactionTimerTests(unittest.TestCase):
    def test_separate_bounded_oneshot_and_opt_in_timer(self):
        service = UNIT.with_name("ai-link-control-compaction.service").read_text()
        timer = UNIT.with_name("ai-link-control-compaction.timer").read_text()
        self.assertIn("Type=oneshot", service)
        self.assertIn(" --compact-ledger --scheduled --execute ", service)
        self.assertRegex(service, r"(?m)^MemoryMax=[1-9]\d*M$")
        self.assertIn("StandardError=journal", service)
        self.assertIn("OnCalendar=", timer)
        installer = INSTALLER.read_text()
        self.assertIn("ai-link-control-compaction.timer ai-link-control-compaction.service", installer)
        self.assertNotRegex(installer, r"systemctl enable[^\n]*ai-link-control-compaction")


if __name__ == "__main__":
    unittest.main()
