import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import runpy


HELPER = Path(__file__).resolve().parents[1] / "install/install-home-file.py"


class HomeInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.target = self.home / ".local/bin/private/client.json"
        self.source = self.root / "source"
        self.source.write_bytes(b'{"ok": true}\n')
        self.backup = self.root / "transaction-slot"

    def invoke(self, action, *options):
        cmd = [sys.executable, "-IB", str(HELPER), "--test-root", action, "unused",
               "unused", str(self.home), str(self.target), str(self.backup)]
        if action == "install":
            cmd.extend([str(self.source), "0644", "json"])
        return subprocess.run([*cmd, *options], capture_output=True, text=True)

    def test_install_verify_and_rollback(self):
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b'{"old": true}')
        self.target.chmod(0o600)
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        for action in ("install", "verify"):
            result = self.invoke(action)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), digest)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.invoke("verify", "--expected-mode", "0644").returncode, 0)
        self.assertNotEqual(self.invoke("verify", "--expected-mode", "0755").returncode, 0)
        self.assertEqual(self.invoke("rollback").returncode, 0)
        self.assertEqual(self.target.read_bytes(), b'{"old": true}')
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_group_writable_profile_directory_refused(self):
        self.target.parent.mkdir(parents=True)
        self.target.parent.chmod(0o775)
        result = self.invoke("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe executor directory: private", result.stderr)
        self.assertFalse(self.target.exists())

    def test_symlink_directory_refused_in_each_operation(self):
        self.assertEqual(self.invoke("install").returncode, 0)
        original = self.target.parent.rename(self.home / "saved")
        self.target.parent.symlink_to(original, target_is_directory=True)
        for action in ("verify", "rollback"):
            self.assertNotEqual(self.invoke(action).returncode, 0)
        self.backup = self.root / "another-slot"
        self.assertNotEqual(self.invoke("install").returncode, 0)
        self.assertEqual((original / self.target.name).read_bytes(), self.source.read_bytes())

    def test_identity_transition_clears_groups_before_switching_uid(self):
        module = runpy.run_path(str(HELPER))
        with mock.patch("pwd.getpwnam", return_value=mock.Mock(pw_uid=1001)), \
             mock.patch("grp.getgrnam", return_value=mock.Mock(gr_gid=1002)), \
             mock.patch.multiple(os, setgroups=mock.DEFAULT, setgid=mock.DEFAULT,
                                 setuid=mock.DEFAULT) as functions:
            calls = mock.Mock()
            for name, function in functions.items():
                calls.attach_mock(function, name)
            module["drop_privileges"]("agent", "agent")
            self.assertEqual(calls.mock_calls, [mock.call.setgroups([]),
                                              mock.call.setgid(1002), mock.call.setuid(1001)])


if __name__ == "__main__":
    unittest.main()
