import hashlib
import io
from pathlib import Path
import shlex
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from fleet_marshal import claude_onboarding, closed_node_agent, codex_onboarding as codex
from .test_marshal_node_add import HOST, PIN, PORT


class CodexOnboardingTests(unittest.TestCase):
    def test_pin_before_publishing_and_idempotent_retry(self):
        native = b"test Codex executable"
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as release:
            member = tarfile.TarInfo(codex.ASSET)
            member.size = len(native)
            release.addfile(member, io.BytesIO(native))
        archive = archive.getvalue()
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        target = Path(temporary) / "codex"
        self.enterContext(patch.object(codex, "CLI", target))
        self.enterContext(patch.object(closed_node_agent, "trusted_directory"))
        download = self.enterContext(patch.object(codex, "urlopen", side_effect=lambda *a, **k: io.BytesIO(archive)))
        check = self.enterContext(patch.object(codex, "check_cli"))
        with self.assertRaisesRegex(codex.InstallError, "SHA-256 mismatch"):
            codex.ensure_cli()
        self.assertFalse(target.exists())
        check.assert_not_called()

        binary_sha = hashlib.sha256(native).hexdigest()
        with patch.multiple(codex, ARCHIVE_SHA256=hashlib.sha256(archive).hexdigest(),
                            BINARY_SHA256=binary_sha):
            codex.ensure_cli()
            self.assertEqual(target.read_bytes(), native)
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)
            codex.ensure_cli()
        self.assertEqual(download.call_count, 2)
        self.assertEqual(check.call_args.args, (target, codex.ACCOUNT, (f"codex-cli {codex.VERSION}",)))
        self.assertEqual(check.call_args.kwargs, {"expected_sha256": binary_sha})

    def test_device_login_uses_pinned_admin_ssh_and_executor_pty(self):
        admin = {"host": HOST, "port": PORT, "login": "admin", "known_hosts": PIN.decode()}
        with patch.object(claude_onboarding.sys.stdin, "isatty", return_value=True), \
                patch.object(claude_onboarding, "helper", return_value=admin) as helper, \
                patch("subprocess.run") as tty:
            tty.return_value.returncode = 0
            self.assertEqual(claude_onboarding.main(["codex-login", "office-pc"], interactive=tty), 0)
        helper.assert_called_once_with(claude_onboarding.run_command, "codex-admin", name="office-pc")
        ssh = tty.call_args.args[0]
        self.assertIn("-t", ssh)
        self.assertIn("StrictHostKeyChecking=yes", ssh)
        remote = shlex.split(ssh[-1])
        self.assertEqual(remote[:8], ["sudo", "-n", "--", "/usr/sbin/runuser", "--pty", "-u", "ai-link-codex", "--"])
        self.assertIn("HOME=/var/lib/ai-link-codex", remote)
        self.assertIn("exec /usr/local/bin/codex login --device-auth", remote)
