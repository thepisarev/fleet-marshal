from __future__ import annotations

import json
import os
import pwd
import runpy
import shlex
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.group_refresh import _MARKER, refresh_assigned_group


class AssignedGroupRefreshTests(unittest.TestCase):
    def test_real_entrypoint_keeps_protocol_group_across_stale_group_reexec(self):
        entry = Path(__file__).resolve().parents[1] / "ai-link"
        real_stat, real_resolve = Path.stat, Path.resolve
        groups = {"ai-link-agent": 998, "ai-link-control-client": 997}
        for verb, agent, expected in (
            ("agent-status", True, 998), ("stuck", True, 998), ("stuck", False, 997),
            ("status", False, 997), ("private text with spaces", False, 997),
        ):
            with self.subTest(verb=verb, agent=agent), tempfile.TemporaryDirectory() as raw:
                state = {"active": None}
                original = [str(entry), verb, "task with ' quotes; $(false)"]
                user = SimpleNamespace(pw_gid=2001, pw_name="claude", pw_dir=raw)

                def execute(path, args, environment):
                    self.assertEqual(args[1], next(k for k, v in groups.items() if v == expected))
                    state["active"] = expected
                    command = shlex.split(args[-1])
                    self.assertEqual(command[:2], ["exec", sys.executable])
                    self.assertEqual(command[3:], [] if " " in verb else [verb])
                    with mock.patch.object(sys, "argv", command[2:]), mock.patch.dict(os.environ, environment):
                        runpy.run_path(str(entry), run_name="__main__")

                def run_cli():
                    self.assertEqual(sys.argv, original)
                    self.assertEqual(state["active"], expected)
                    return 0

                with (
                    mock.patch.object(sys, "argv", original.copy()),
                    mock.patch.dict(os.environ, {}, clear=True),
                    mock.patch("fleet_marshal.group_refresh.grp.getgrnam", side_effect=lambda n: SimpleNamespace(gr_gid=groups[n], gr_mem=["claude"])),
                    mock.patch("fleet_marshal.group_refresh.pwd.getpwuid", return_value=user),
                    mock.patch("fleet_marshal.group_refresh._group_is_active", side_effect=lambda gid: state["active"] == gid),
                    mock.patch.object(Path, "resolve", lambda p, **kw: p if str(p) == "/usr/bin/sg" else real_resolve(p, **kw)),
                    mock.patch.object(Path, "stat", lambda p, **kw: SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | stat.S_ISUID | 0o755) if str(p) == "/usr/bin/sg" else real_stat(p, **kw)),
                    mock.patch("fleet_marshal.group_refresh.os.execve", side_effect=execute),
                    mock.patch("fleet_marshal.config.load_config", return_value=SimpleNamespace(
                        owner=None, agent={} if agent else None)),
                    mock.patch("fleet_marshal.cli.run_cli", side_effect=run_cli),
                    self.assertRaises(SystemExit) as result,
                ):
                    runpy.run_path(str(entry), run_name="__main__")
                self.assertEqual(result.exception.code, 0)
                self.assertFalse(list((Path(raw) / ".cache/ai-link-group-reexec").glob("argv-*")))

    def test_an_active_group_never_reexecutes(self):
        group = SimpleNamespace(gr_gid=998, gr_mem=["example-user"])
        user = SimpleNamespace(pw_gid=2001, pw_name="example-user", pw_dir="/tmp")
        with (
            mock.patch("fleet_marshal.group_refresh.grp.getgrnam", return_value=group),
            mock.patch("fleet_marshal.group_refresh.pwd.getpwuid", return_value=user),
            mock.patch("fleet_marshal.group_refresh.os.getegid", return_value=2001),
            mock.patch("fleet_marshal.group_refresh.os.getgroups", return_value=[998]),
            mock.patch("fleet_marshal.group_refresh.os.execve") as execute,
        ):
            refresh_assigned_group("ai-link", Path("/tmp/alink"), ["alink", "list"])
        execute.assert_not_called()

    def test_an_unassigned_account_is_not_granted_the_group(self):
        group = SimpleNamespace(gr_gid=998, gr_mem=[])
        user = SimpleNamespace(pw_gid=2001, pw_name="example-user", pw_dir="/tmp")
        with (
            mock.patch("fleet_marshal.group_refresh.grp.getgrnam", return_value=group),
            mock.patch("fleet_marshal.group_refresh.pwd.getpwuid", return_value=user),
            mock.patch("fleet_marshal.group_refresh.os.getegid", return_value=2001),
            mock.patch("fleet_marshal.group_refresh.os.getgroups", return_value=[]),
            mock.patch("fleet_marshal.group_refresh.os.execve") as execute,
        ):
            refresh_assigned_group("ai-link", Path("/tmp/alink"), ["alink", "list"])
        execute.assert_not_called()

    def test_reentry_restores_exact_argv_and_unlinks_transfer(self):
        group = SimpleNamespace(gr_gid=os.getegid(), gr_mem=[])
        current = pwd.getpwuid(os.geteuid())
        user = SimpleNamespace(
            pw_gid=current.pw_gid,
            pw_name=current.pw_name,
            pw_dir=current.pw_dir,
        )
        with tempfile.TemporaryDirectory() as raw:
            transfer = Path(raw) / "argv"
            expected = ["alink", "codex-implement", "строго как данные"]
            transfer.write_text(json.dumps(expected), encoding="utf-8")
            transfer.chmod(0o600)
            original = list(os.sys.argv)
            try:
                with (
                    mock.patch("fleet_marshal.group_refresh.grp.getgrnam", return_value=group),
                    mock.patch("fleet_marshal.group_refresh.pwd.getpwuid", return_value=user),
                    mock.patch.dict(os.environ, {_MARKER: str(transfer)}, clear=False),
                ):
                    refresh_assigned_group("ai-link", Path("/tmp/alink"))
                self.assertEqual(os.sys.argv, expected)
                self.assertFalse(transfer.exists())
            finally:
                os.sys.argv[:] = original

    def test_reentry_refuses_when_sg_did_not_activate_the_group(self):
        group = SimpleNamespace(gr_gid=987654, gr_mem=["example-user"])
        current = pwd.getpwuid(os.geteuid())
        user = SimpleNamespace(
            pw_gid=current.pw_gid,
            pw_name=current.pw_name,
            pw_dir=current.pw_dir,
        )
        with tempfile.TemporaryDirectory() as raw:
            transfer = Path(raw) / "argv"
            transfer.write_text(json.dumps(["alink", "list"]), encoding="utf-8")
            transfer.chmod(0o600)
            with (
                mock.patch("fleet_marshal.group_refresh.grp.getgrnam", return_value=group),
                mock.patch("fleet_marshal.group_refresh.pwd.getpwuid", return_value=user),
                mock.patch.dict(os.environ, {_MARKER: str(transfer)}, clear=False),
                self.assertRaises(PermissionError),
            ):
                refresh_assigned_group("ai-link", Path("/tmp/alink"))


if __name__ == "__main__":
    unittest.main()
