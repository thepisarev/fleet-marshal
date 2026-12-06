"""Regression tests for the provider identities and root-owned session profile."""
import contextlib
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HELPER = Path(__file__).with_name("ai-link-session")


class SessionProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profile = {"host": "linux-node", "session_cli": str(self.root / "session")}
        self.profile["preflight_adapter"] = "fixture-preflight-v1"
        self.uids = {"root": 0, "ai-link-control": 101}
        for index, role in enumerate(("claude", "grok", "review"), 200):
            account = f"fixture-{role}"
            self.profile[f"{role}_user"] = account
            self.profile[f"{role}_home"] = str(self.root / account)
            self.uids[account] = index

    def load(self, **fields):
        def lookup(name):
            return SimpleNamespace(pw_uid=self.uids[name])

        (self.root / "session.json").write_text(json.dumps(self.profile | fields))
        with patch.object(pwd, "getpwnam", side_effect=lookup):
            return runpy.run_path(str(HELPER), {"PRIVATE_PROFILE_DIR": self.root})

    def test_provider_paths_and_account_are_bound_together(self):
        config = self.load()
        self.assertEqual(config["PREFLIGHT_ADAPTER"], self.profile["preflight_adapter"])
        self.assertEqual(config["HOST_ID"], self.profile["host"])
        self.assertEqual(config["session_cli"](), self.profile["session_cli"])
        select = config["select_task_provider"]
        for role in ("grok", "claude"):
            home = Path(self.profile[f"{role}_home"])
            select({"workdir": str(home / "worktrees" / "task")})
            self.assertEqual(select.__globals__["AGENT_HOME"], home)
            self.assertEqual(select.__globals__["AGENT_USER"], self.profile[f"{role}_user"])
            self.assertIn(str(home / "worktrees"), config["ALLOWED_ROOTS"])

    def test_private_profile_requires_preflight_adapter_before_dispatch(self):
        del self.profile["preflight_adapter"]
        diagnostic = io.StringIO()
        with contextlib.redirect_stderr(diagnostic), self.assertRaises(SystemExit) as refused:
            self.load()
        self.assertEqual(refused.exception.code, 69)
        self.assertIn("preflight_adapter", diagnostic.getvalue())
        self.assertIn(str(self.root / "session.json"), diagnostic.getvalue())

    def test_profile_rejects_invalid_identity_and_paths(self):
        for fields in (
            {"preflight_adapter": 1}, {"preflight_adapter": "bad/id"},
            {"preflight_adapter": ""}, {"preflight_adapter": "x" * 65},
            {"host": "bad id"}, {"claude_user": "root"}, {"claude_user": "ai-link-agent"},
            {"claude_user": "x;"}, {"claude_user": self.profile["review_user"]},
            {"session_cli": "../bin"}, {"claude_home": "/"}, {"grok_home": "/srv/../usr"},
            {"grok_home": self.profile["claude_home"]},
            {"grok_home": self.profile["claude_home"] + "/child"},
        ):
            with self.subTest(fields=fields), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(**fields)
        for uid in (0, 101, 201):
            self.uids[self.profile["claude_user"]] = uid
            with self.subTest(uid=uid), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load()

    def test_source_account_cannot_alias_boundary_or_provider(self):
        select = self.load()["select_source"]
        source = {"account": "git-source", "root": "/srv/git", "path": "/srv/git/repo"}
        for uid in (0, 101, 200, 201, 202):
            with patch.object(pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=uid)), self.subTest(uid=uid):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    select("preflight", [source["path"]], {"source": source})

    def test_profile_descriptor_checks(self):
        read = self.load()["read_session_profile"]
        target = self.root / "session.json"
        target.write_text(json.dumps(self.profile))
        original_stat = os.fstat
        self.root.chmod(0o755)
        target.chmod(0o644)

        def read_as(*owners):
            owners = iter(owners)
            def info(fd):
                st = original_stat(fd)
                return SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size, st_uid=next(owners))
            with patch.object(os, "fstat", side_effect=info):
                return read(self.root)

        self.assertEqual(read_as(0, 0), self.profile)
        for owners in ((1,), (0, 1)):
            with self.assertRaises(ValueError):
                read_as(*owners)
        self.root.chmod(0o775)
        with self.assertRaises(ValueError):
            read_as(0)
        self.root.chmod(0o755)
        target.chmod(0o666)
        with self.assertRaises(ValueError):
            read_as(0, 0)
        target.chmod(0o644)
        target.write_bytes(b"x" * 16385)
        with self.assertRaises(ValueError):
            read_as(0, 0)
        target.unlink()
        os.mkfifo(target)
        with self.assertRaises(ValueError):
            read_as(0, 0)
        target.unlink()
        target.symlink_to("absent")
        with self.assertRaises(OSError):
            read_as(0)
        with self.assertRaises(OSError):
            read(self.root / "missing-dir")


if __name__ == "__main__":
    unittest.main()
