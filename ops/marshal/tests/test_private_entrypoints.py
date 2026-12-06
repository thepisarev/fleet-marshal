"""Trust boundaries around the private wrappers and the adjacent client profile."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import Mock, patch

from .harness import PACKAGE_ROOT


class PrivateEntrypointsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def copy(self, name):
        return Path(shutil.copyfile(PACKAGE_ROOT / "bin" / name, self.directory / name))

    def refused(self, executable, reason):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as raised:
            runpy.run_path(str(executable))
        self.assertEqual(raised.exception.code, 69)
        self.assertIn(reason, errors.getvalue())

    def test_both_wrappers_verify_bytes_and_reject_indirection(self):
        for wrapper, implementation in (
            ("marshal-local-agent", "ai-link-session-agent"),
            ("marshal-local-session", "ai-link-session"),
        ):
            with self.subTest(wrapper=wrapper):
                executable = self.copy(wrapper)
                adjacent = self.directory / implementation
                self.refused(executable, "cannot load ")
                adjacent.write_text("raise AssertionError('unchecked code executed')")
                self.refused(executable, "digest mismatch")
                adjacent.unlink()
                adjacent.symlink_to(PACKAGE_ROOT / "bin" / implementation)
                self.refused(executable, "cannot load ")
                adjacent.unlink()
                self.copy(implementation)
                adjacent.chmod(0o666)
                self.refused(executable, "unsafe implementation")
                adjacent.chmod(0o644)
                os.link(adjacent, adjacent.with_suffix(".link"))
                self.refused(executable, "unsafe implementation")

    def test_client_profile_and_marker_identifier(self):
        client = self.copy("alink")
        public = runpy.run_path(str(client))
        # Without a private marker the client names the active profile's roles.
        from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
        self.assertEqual((public["CLAUDE_HOST"], public["CODEX_HOST"], public["SESSION_ID_ENV"]),
                         (COORDINATOR, CODEX_MAC, "AI_LINK_SESSION_ID"))
        (self.directory / ".ai-link-private").touch()
        self.refused(client, "private installation requires private/client.json")
        config = self.directory / "private"
        config.mkdir()
        profile = config / "client.json"
        self.refused(client, "cannot load private/client.json")
        valid = {"claude_host": "linux-01", "codex_host": "mac-01", "session_id_env": "MY_SESSION_ID"}
        for field in valid:
            with self.subTest(missing=field):
                incomplete = valid.copy()
                del incomplete[field]
                profile.write_text(json.dumps(incomplete))
                self.refused(client, f"missing required field {field}")
        for field in ("claude_host", "codex_host"):
            for bad_host in ("", "host/subpath", 42):
                with self.subTest(field=field, bad_host=bad_host):
                    profile.write_text(json.dumps({**valid, field: bad_host}))
                    self.refused(client, f"{field} must match")
        for name in ("a/b", "2KEY", 42):
            with self.subTest(name=name):
                profile.write_text(json.dumps({**valid, "session_id_env": name}))
                self.refused(client, "invalid session_id_env")
        profile.unlink()
        profile.symlink_to(PACKAGE_ROOT / "bin/private/client.json")
        self.refused(client, "cannot load private/client.json")
        profile.unlink()
        profile.write_text(json.dumps(valid))
        profile.chmod(0o666)
        self.refused(client, "unsafe client profile")
        profile.chmod(0o644)
        prefs = runpy.run_path(str(client))
        self.assertEqual((prefs["CLAUDE_HOST"], prefs["CODEX_HOST"]), ("linux-01", "mac-01"))
        self.assertEqual(prefs["SESSION_ID_ENV"], "MY_SESSION_ID")
        gate = self.directory / ".local/state/ai-link/wait-on"
        gate.mkdir(parents=True)
        (gate / "all").touch()
        remote = Mock(return_value=True)
        ssh = Mock()
        ssh.agent = {"command": ["ssh"]}
        wait = prefs["session_wait"]
        with patch.dict(wait.__globals__, remote_context=remote, load_config=lambda: ssh):
            with patch.dict(os.environ, HOME=str(self.directory), MY_SESSION_ID="session-1"):
                self.assertTrue(wait())
            for session in ("/tmp/elsewhere", "../escape", ".", "..", ""):
                with self.subTest(session=session), patch.dict(os.environ, HOME=str(self.directory), MY_SESSION_ID=session):
                    self.assertFalse(wait())
