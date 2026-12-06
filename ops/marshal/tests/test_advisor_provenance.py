"""Exercise descriptor traversal without requiring root or modifying the installation."""
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal import app_server, live_supervisor


class AdvisorProvenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.local = root / "usr/local"
        self.lib = self.local / "lib"
        self.parent = self.lib / "ai-link"
        self.private = self.parent / "private"
        self.private.mkdir(parents=True)
        self.source = self.private / "advisors.py"
        self.source.write_text("VALUE = 42\n")
        self.foreign_inode = None
        self.foreign_uid = 501
        self.foreign_gid = 80

        # Virtualize the filesystem root and ownership. openat, NOFOLLOW, mode,
        # inode identity, reads and descriptor lifetime are exercised for real.
        real_open, real_fstat = os.open, os.fstat

        def open_at(path, flags, **kwargs):
            return real_open(root if path == "/" else path, flags, **kwargs)

        def owner_stat(fd):
            info = real_fstat(fd)
            foreign = info.st_ino == self.foreign_inode
            return SimpleNamespace(st_mode=info.st_mode,
                                   st_uid=self.foreign_uid if foreign else 0,
                                   st_gid=self.foreign_gid if foreign else 0)

        for target, value in [
                ("_ADVISOR_SOURCE", Path("/usr/local/lib/ai-link/private/advisors.py")),
                ("sys.platform", "darwin"), ("os.geteuid", lambda: 501),
                ("pwd.getpwuid", lambda uid: SimpleNamespace(pw_name="executor", pw_gid=20)),
                ("os.getgrouplist", lambda name, gid: [gid, 80]),
                ("os.open", open_at), ("os.fstat", owner_stat)]:
            mock = patch("fleet_marshal.app_server." + target, value)
            mock.start()
            self.addCleanup(mock.stop)

    def assert_untrusted(self):
        for check in (app_server.advisor_policy_installed, app_server.load_advisor_policy):
            with self.assertRaises(app_server.AppServerError):
                check()

    def test_root_owned_source_only(self):
        (self.private / "__init__.py").write_text("raise AssertionError('unexpected import')")
        self.assertTrue(app_server.advisor_policy_installed())
        self.assertEqual(app_server.load_advisor_policy().VALUE, 42)

    def test_executes_source_from_the_checked_descriptor(self):
        checked_inode = self.source.stat().st_ino
        trusted_stat = os.fstat

        def replace_after_check(fd):
            info = trusted_stat(fd)
            if os.stat(fd).st_ino == checked_inode:
                replacement = self.source.with_suffix(".new")
                replacement.write_text("VALUE = 17\n")
                replacement.replace(self.source)
            return info

        with patch.object(os, "fstat", replace_after_check):
            self.assertEqual(app_server.load_advisor_policy().VALUE, 42)
        self.assertEqual(self.source.read_text(), "VALUE = 17\n")

    def test_optional_file_absent(self):
        self.source.unlink()
        self.assertFalse(app_server.advisor_policy_installed())
        with self.assertRaisesRegex(app_server.AppServerError, "not installed"):
            app_server.load_advisor_policy()

    def test_symlinked_policy_and_ancestor(self):
        for path in (self.source, self.parent):
            with self.subTest(path=path):
                dest = path.with_suffix(".real")
                path.rename(dest)
                path.symlink_to(dest, target_is_directory=dest.is_dir())
                self.assert_untrusted()
                path.unlink()
                dest.rename(path)

    def test_foreign_owner_anywhere_in_chain(self):
        for path in (self.local, self.parent, self.private, self.source):
            with self.subTest(path=path):
                self.foreign_inode = path.stat().st_ino
                self.assert_untrusted()

    def test_group_or_other_write_anywhere_in_chain(self):
        for path in (self.parent, self.private, self.source):
            mode = path.stat().st_mode
            for bit in (0o020, 0o002):
                with self.subTest(path=path, bit=bit):
                    path.chmod(mode | bit)
                    self.assert_untrusted()
                    path.chmod(mode)

    def test_live_supervisor_loads_policy_through_homebrew_parent(self):
        self.foreign_inode = self.lib.stat().st_ino
        self.lib.chmod(0o775)
        self.parent.chmod(0o755)
        (self.parent / "advisor-profile").write_text("required\n")
        self.assertTrue(app_server.advisor_policy_installed())
        self.assertEqual(live_supervisor.installed_advisor_policy().VALUE, 42)

    def test_world_writable_homebrew_parent_is_refused(self):
        self.foreign_inode = self.lib.stat().st_ino
        self.lib.chmod(0o777)
        self.assert_untrusted()

    def test_group_writable_installation_below_homebrew_parent_is_refused(self):
        self.foreign_inode = self.lib.stat().st_ino
        self.lib.chmod(0o775)
        self.parent.chmod(0o775)
        self.assert_untrusted()

    def test_homebrew_parent_requires_executor_owner_and_group(self):
        self.foreign_inode = self.lib.stat().st_ino
        self.lib.chmod(0o775)
        for uid, gid in ((502, 80), (501, 81)):
            with self.subTest(uid=uid, gid=gid):
                self.foreign_uid, self.foreign_gid = uid, gid
                self.assert_untrusted()

    def test_homebrew_exception_is_limited_to_the_macos_installation(self):
        self.foreign_inode = self.lib.stat().st_ino
        self.lib.chmod(0o775)
        with patch.object(app_server.sys, "platform", "linux"):
            self.assert_untrusted()
        (self.lib / "other.py").write_text("VALUE = 42\n")
        with self.assertRaises(app_server.AppServerError):
            app_server.read_trusted_installation_file(Path("/usr/local/lib/other.py"))
