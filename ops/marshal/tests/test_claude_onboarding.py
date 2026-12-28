"""Pinned channel, secret handling, CLI installation and interactive login."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import hashlib
import json
import os
import runpy
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fleet_marshal import claude_node_auth as auth, claude_onboarding as command


WIRE = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"x" * 32
ADMIN = {"host": "example.test", "port": 2222, "login": "admin", "share_login": None,
         "known_hosts": "[example.test]:2222 ssh-ed25519 " + base64.b64encode(WIRE).decode() + "\n"}


class OnboardingTests(unittest.TestCase):
    def test_installed_version_matches_latest_reviewed_catalog_entry(self):
        catalog, = Path(__file__).resolve().parents[2].glob("*/ai-link-codex-catalog")
        versions = runpy.run_path(str(catalog))["CATALOGS"]["claude-linux-v1"]["versions"]
        self.assertEqual(command.CLAUDE_CLI_VERSION, versions[-1])

    def test_token_only_in_stdin_with_no_remote_output_or_secret_log(self):
        secret = "sample-oauth"
        for rc in (0, 1):
            commands = []
            def run(args, *, input):
                commands.append(args)
                self.assertEqual(json.loads(input), {"CLAUDE_CODE_OAUTH_TOKEN": secret})
                # Even a misconfigured SSH peer returning the secret on failure is safe.
                return subprocess.CompletedProcess(args, rc, secret.encode(), secret.encode())
            stream = io.TextIOWrapper(io.BytesIO((secret + "\n").encode()))
            output = io.StringIO()
            with patch.object(command.sys, "stdin", stream), redirect_stderr(output), redirect_stdout(output), \
                    patch.object(command, "helper", return_value=ADMIN) as helper:
                status = command.main(["claude-token", "test", "--type", "oauth"], run=run)
            self.assertEqual(bool(status), bool(rc))
            self.assertNotIn(secret, str(commands))
            self.assertNotIn(secret, output.getvalue())
            self.assertIn("</dev/null", commands[0][-1])
            self.assertIn("-T", commands[0])
            self.assertIn("StrictHostKeyChecking=yes", commands[0])
            helper.assert_called_once_with(run, "claude-admin", name="test")
            if not rc:
                self.assertEqual(output.getvalue(), "")

    def test_remote_pipe_delivers_complete_frame_outside_sudo_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            sudo = Path(tmp) / "sudo"
            frame = b'{"ANTHROPIC_API_KEY":"example"}'
            sudo.write_text(f"#!{sys.executable}\n"
                            "import hashlib, os, stat, sys\n"
                            "assert not sys.stdin.buffer.read()\n"
                            "assert stat.S_ISFIFO(os.stat(sys.argv[-1]).st_mode)\n"
                            "with open(sys.argv[-1], 'rb') as pipe: data = pipe.read()\n"
                            f"assert hashlib.sha256(data).hexdigest() == '{hashlib.sha256(frame).hexdigest()}'\n")
            sudo.chmod(0o755)
            result = subprocess.run(command.remote_command("claude-token", "test"), shell=True,
                                    env={"PATH": f"{tmp}:/usr/bin:/bin", "TMPDIR": tmp},
                                    input=frame, capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
            self.assertEqual(list(Path(tmp).iterdir()), [sudo])

    def test_credentials_in_invalid_arguments_are_redacted(self):
        output = io.StringIO()
        with self.assertRaises(SystemExit), redirect_stderr(output):
            command.main(["claude-token", "test", "sample-invalid"])
        self.assertNotIn("sample-invalid", output.getvalue())

    def test_token_types_and_atomic_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "credential"
            with patch.object(command.pair, "TOKEN", target), patch.object(command.pair, "check_parent"), \
                    patch.object(command.os, "fchown") as chown:
                sample = "test-fixture"
                auth.write_token(command.token_frame(sample, "api-key"), 123)
                chown.assert_called_once()
                self.assertEqual(chown.call_args.args[1:], (0, 123))
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
                self.assertEqual(json.loads(target.read_bytes()), {"ANTHROPIC_API_KEY": sample})
                self.assertEqual(list(Path(tmp).iterdir()), [target])
                self.assertEqual(command.token_frame("explicit", "oauth"), {"CLAUDE_CODE_OAUTH_TOKEN": "explicit"})
                for value in ("", "unknown", "sample\nsplit"):
                    with self.assertRaises(command.UsageError):
                        command.token_frame(value, None)

    def test_login_selects_executor_home_interactive_tty_and_health(self):
        home = "/var/lib/ai-link-claude"
        args = auth.login_command(SimpleNamespace(pw_name="ai-link-claude", pw_dir=home))
        self.assertEqual(args[:7], ["/usr/sbin/runuser", "--pty", "-u", "ai-link-claude", "--", "/usr/bin/env", "-i"])
        self.assertIn(f"HOME={home}", args)
        self.assertEqual(args[args.index("--bind") + 1:args.index("--bind") + 3], [home + "/.claude"] * 2)
        self.assertEqual(args[args.index("/usr/bin/script"):],
                         ["/usr/bin/script", "--quiet", "--return", "--command",
                          "exec /usr/local/bin/claude auth login", "/dev/null"])
        self.assertIn("--unshare-pid", args)
        self.assertIn("--new-session", args)
        self.assertNotIn("/dev/tty", args)
        with patch.object(command.sys.stdin, "isatty", return_value=True), \
                patch.object(command, "helper", side_effect=[ADMIN, {}]) as helper, \
                patch("subprocess.run") as tty, redirect_stdout(io.StringIO()):
            tty.return_value.returncode = 0
            self.assertEqual(command.main(["claude-login", "test"], interactive=tty), 0)
        self.assertIn("-t", tty.call_args.args[0])
        self.assertIn("StrictHostKeyChecking=yes", tty.call_args.args[0])
        self.assertEqual([c.args[1] for c in helper.call_args_list], ["claude-admin", "claude-health"])

    def test_install_plan_and_nested_failure(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(command, "CLI", Path(tmp) / "claude"), \
                patch.object(command.pair, "check_parent"), patch.object(command, "run_setup") as run, \
                patch.object(command, "install_native") as install, patch.object(command.shutil, "which", return_value=None):
            run.side_effect = [SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]
            with self.assertRaisesRegex(command.InstallError, "AppArmor"):
                command.ensure_cli(install=True, account="tester")
            apt, probe = [call.args[0] for call in run.call_args_list]
            self.assertEqual(apt[-7:], ["bubblewrap", "socat", "ripgrep", "acl", "fuse3", "python3-fusepy", "npm"])
            self.assertEqual(probe[:4], ["/usr/sbin/runuser", "-u", "tester", "--"])
            self.assertEqual(probe.count("/usr/bin/bwrap"), 2)
            outer = ["/usr/bin/bwrap", "--unshare-all", "--ro-bind", "/", "/", "--tmpfs", "/tmp"]
            self.assertEqual(probe[4:], [*outer, "--proc", "/proc", "--", *outer, "--", "/bin/true"])
            install.assert_not_called()

    @patch.object(command, "native_pin", return_value=("v", "x64", "0" * 64))
    def test_shared_login_requires_fuse_as_executor(self, pin):
        with patch.object(command.pair, "check_parent"), patch.object(command, "check_cli"), \
                patch.object(command.os.path, "lexists", return_value=True), patch.object(Path, "is_file", return_value=True), \
                patch.object(command.os, "access", return_value=True), patch.object(command, "run_setup") as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(command.InstallError, "/dev/fuse"):
                command.ensure_cli(install=False, account="tester")
            probe, = run.call_args.args
            self.assertEqual(probe, ["/usr/sbin/runuser", "-u", "tester", "--",
                                     "/usr/local/libexec/ai-link/ai-link-claude-boundary", "_probe-session-view"])

    def test_missing_native_pin_stops_before_package_install(self):
        with patch.object(command, "CLAUDE_NATIVE_SHA256", {}), patch.object(command, "run_setup") as run:
            with self.assertRaisesRegex(command.InstallError, "No pinned SHA-256"):
                command.install_native()
            run.assert_not_called()

    def test_only_digest_verified_native_executable_is_published(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "claude"
            def npm(args):
                self.assertIn("--ignore-scripts", args)
                self.assertIn("--registry=https://registry.npmjs.org", args)
                self.assertEqual(args[-1], "@anthropic-ai/claude-code-linux-x64@" + version)
                prefix = Path(args[args.index("--prefix") + 1])
                native = prefix / "lib/node_modules/@anthropic-ai/claude-code-linux-x64/claude"
                native.parent.mkdir(parents=True)
                native.write_bytes(b"\x7fELFsimulated")
                return SimpleNamespace(returncode=0)
            version = command.CLAUDE_CLI_VERSION.split()[0]
            pins = {version: {"x64": "0" * 64}}
            original = Path.stat
            def stat_as_root(path, **kwargs):
                info = list(original(path, **kwargs))
                info[stat.ST_UID] = 0
                return os.stat_result(info)
            with patch.object(command, "CLI", target), patch.object(command, "run_setup", side_effect=npm), \
                    patch.object(command.pair, "check_parent"), patch.object(command, "check_cli") as check, \
                    patch.object(command.os, "uname", return_value=SimpleNamespace(machine="x86_64")), \
                    patch.object(command, "CLAUDE_NATIVE_SHA256", pins), patch.object(Path, "stat", stat_as_root):
                with self.assertRaisesRegex(command.InstallError, "SHA-256 mismatch"):
                    command.install_native()
                check.assert_not_called()
                self.assertFalse(target.exists())
                pins[version]["x64"] = hashlib.sha256(b"\x7fELFsimulated").hexdigest()
                command.install_native()
                check.assert_called_once()
            self.assertTrue(stat.S_ISREG(target.lstat().st_mode))
            self.assertEqual(target.read_bytes(), b"\x7fELFsimulated")
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)

    def test_refuses_existing_symlink_and_wrong_version_before_package_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp) / "claude"
            cli.symlink_to("absent")
            with patch.object(command, "CLI", cli), patch.object(command.pair, "check_parent"), \
                    patch.object(command, "native_pin", return_value=("v", "arch", hashlib.sha256(b"pinned").hexdigest())), \
                    patch.object(auth, "run_setup") as run:
                with self.assertRaisesRegex(command.InstallError, "no symlinks"):
                    command.ensure_cli(install=True, account="test")
                run.assert_not_called()
                cli.unlink()
                cli.write_bytes(b"different")
                with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)):
                    for install in (False, True):
                        with self.assertRaisesRegex(command.InstallError, "SHA-256 mismatch"):
                            command.ensure_cli(install=install, account="test")
                    run.assert_not_called()
                    cli.write_bytes(b"pinned")
                    run.return_value = SimpleNamespace(stdout=b"old", returncode=0)
                    with self.assertRaisesRegex(command.InstallError, "report exactly"):
                        command.ensure_cli(install=True, account="test")
                    self.assertEqual(run.call_count, 1)
