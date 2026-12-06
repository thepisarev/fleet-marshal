from __future__ import annotations

import csv
import io
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from importlib.machinery import SourceFileLoader
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

from fleet_marshal_telegram_owner.config import ConfigError, load_config


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install/install-ai-link-telegram-owner"
UNINSTALLER = ROOT / "install/uninstall-ai-link-telegram-owner"
MANIFEST = ROOT / "install/telegram-owner.manifest.tsv"
POLLER_PREFLIGHT = ROOT / "install/assert-poller-stopped-disabled"
SAFE_REMOVER = ROOT / "install/safe-uninstall-sidecar-path.py"


class PackagingTests(unittest.TestCase):
    def test_example_config_accepts_a_configured_token_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            example = json.loads((ROOT / "config.example.json").read_text())
            self.assertEqual(example["token_file"], "/path/to/bot.token")
            self.assertEqual(example["expected_username"], "<bot_username>")
            token = root / "bot.token"
            token.write_text("123:fixture\n")
            token.chmod(0o400)
            example.update(token_file=str(token), expected_username="ExampleOwnerBot")
            source = root / "telegram-owner.json"
            source.write_text(json.dumps(example))
            source.chmod(0o400)
            config = load_config(source)
            self.assertEqual(config.token_file, token)
            self.assertEqual(config.expected_username, "ExampleOwnerBot")
            self.assertEqual(config.allowed_user_ids, config.allowed_chat_ids)

    def test_readiness_accepts_standard_private_installation(self):
        marker = 'python3 -I -B - "$source_root" /etc/ai-link/telegram-owner.json <<\'PY\'\n'
        _, found, after_marker = INSTALLER.read_text(encoding="utf-8").partition(marker)
        self.assertEqual(found, marker)
        preflight = compile(after_marker.split("\nPY\n", 1)[0], str(INSTALLER), "exec")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "telegram-owner.json"
            token = root / "telegram-owner.token"
            key = root / "ingress.key"
            fixture = json.loads((ROOT / "config.example.json").read_text())
            fixture.update(token_file=str(token), owner_key=str(key), expected_username="ExampleOwnerBot")
            source.write_text(json.dumps(fixture), encoding="utf-8")
            token.write_text("123:fixture\n", encoding="ascii")
            key.write_bytes(b"0" * 64 + b"\n")
            for path in (source, token, key):
                # Model a service UID distinct from the installer's root UID.
                if os.geteuid() == 0:
                    os.chown(path, 19702, 19702)
                path.chmod(0o400)
            metadata = source.stat()
            account = SimpleNamespace(pw_uid=metadata.st_uid, pw_gid=metadata.st_gid)
            self.assertNotEqual(account.pw_uid, 0)

            with (
                mock.patch.object(sys, "argv", ["-", str(ROOT), str(source)]),
                mock.patch.object(pwd, "getpwnam", return_value=account),
                mock.patch.object(os, "getuid", return_value=0),
            ):
                exec(preflight, {})
                source.chmod(0o640)
                with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as caught:
                    exec(preflight, {})
                self.assertEqual(caught.exception.code, 69)
                self.assertIn("wrong private prerequisite metadata", stderr.getvalue())
            source.chmod(0o400)
            with mock.patch.object(os, "getuid", return_value=account.pw_uid):
                self.assertEqual(load_config(source).token_file, token)

    def test_config_refuses_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "telegram-owner.json"
            os.mkfifo(source, mode=0o400)
            open_file = os.open

            def require_nonblocking(path, flags):
                self.assertTrue(flags & os.O_NONBLOCK)
                return open_file(path, flags)

            with mock.patch.object(os, "open", side_effect=require_nonblocking):
                with self.assertRaisesRegex(ConfigError, "single-link regular file"):
                    load_config(source)

    def test_success_message_returns_zero_with_or_without_optional_check(self):
        tail = INSTALLER.read_text().split('echo "Telegram owner sidecar staged, verified, stopped and disabled."', 1)[1]
        for verify_ready in (0, 1):
            result = subprocess.run(
                ["bash", "-ec", f"verify_ready={verify_ready}\n{tail}"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("pre-cutover check passed" in result.stdout, bool(verify_ready))

    @staticmethod
    def _fake_uninstall(root: Path, *, state: str = "active") -> tuple[Path, Path, Path, dict[str, str]]:
        rootfs = root / "root"
        commands = rootfs / "commands"
        commands.mkdir(parents=True)
        (rootfs / ".ai-link-telegram-owner-uninstall-test-root").write_text(
            "AI-LINK-TELEGRAM-OWNER-UNINSTALL-TEST-ROOT\n", encoding="utf-8"
        )
        for logical, content in {
            "etc/systemd/system/ai-link-telegram-owner.service": "unit",
            "usr/lib/tmpfiles.d/ai-link-telegram-owner.conf": "tmpfiles",
            "usr/local/lib/ai-link-telegram-owner/payload.py": "code",
            "var/lib/ai-link-owner-telegram/state.sqlite3": "state",
            "etc/ai-link/telegram-owner.json": "config",
            "etc/ai-link/telegram-owner.token": "token",
        }.items():
            target = rootfs / logical
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        state_file, calls = root / "service-state", root / "calls"
        state_file.write_text(state, encoding="utf-8")
        systemctl = commands / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            "set -u\n"
            "state=$(cat \"$FAKE_STATE_FILE\")\n"
            "printf '%s\\n' \"$*\" >> \"$FAKE_CALLS\"\n"
            "case \"$1:$state\" in\n"
            "  is-active:active) echo active; exit 0;;\n"
            "  is-enabled:active) echo enabled; exit 0;;\n"
            "  is-active:off|is-active:residual) echo inactive; exit 3;;\n"
            "  is-enabled:off) echo disabled; exit 1;;\n"
            "  is-enabled:residual) echo enabled; exit 0;;\n"
            "  is-active:absent) echo unknown; exit 4;;\n"
            "  is-enabled:absent) echo not-found; exit 1;;\n"
            "  is-active:technical|is-enabled:technical) exit 1;;\n"
            "  is-active:mystery) echo inactive; exit 3;;\n"
            "  is-enabled:mystery) echo mystery-state; exit 0;;\n"
            "esac\n"
            "if [ \"$1\" = disable ]; then\n"
            "  [ \"${FAKE_DISABLE_FAIL:-0}\" = 0 ] || exit 1\n"
            "  [ \"$state\" = residual ] || echo off > \"$FAKE_STATE_FILE\"\n"
            "  exit 0\n"
            "fi\n"
            "[ \"$1\" = daemon-reload ] && exit 0\n"
            "exit 64\n",
            encoding="utf-8",
        )
        systemctl.chmod(0o755)
        environment = {
            "PATH": "/usr/bin:/bin",
            "FAKE_STATE_FILE": str(state_file),
            "FAKE_CALLS": str(calls),
        }
        return rootfs, commands, calls, environment

    @staticmethod
    def _run_uninstall(
        rootfs: Path,
        commands: Path,
        environment: dict[str, str],
        *arguments: str,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                str(UNINSTALLER),
                *arguments,
                "--test-root",
                str(rootfs),
                "--test-command-dir",
                str(commands),
            ],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dedicated_installer_and_uninstaller_are_valid_shell(self):
        for script in (INSTALLER, UNINSTALLER, POLLER_PREFLIGHT, SAFE_REMOVER):
            self.assertTrue(os.access(script, os.X_OK), script)
            argv = ["python3", str(script)] if script.suffix == ".py" else ["bash", "-n", str(script)]
            result = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                check=False,
            )
            if script.suffix == ".py":
                self.assertIn("usage:", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_install_manifest_is_complete_and_sources_exist(self):
        rows = []
        with MANIFEST.open(newline="", encoding="utf-8") as stream:
            for row in csv.reader(stream, delimiter="\t"):
                if row and not row[0].startswith("#"):
                    rows.append(row)
        self.assertEqual(len(rows), 11)
        self.assertEqual({row[0] for row in rows}, {"file"})
        self.assertEqual(len({row[2] for row in rows}), len(rows))
        self.assertTrue(all((ROOT / row[1]).is_file() for row in rows))
        self.assertEqual(
            {row[2] for row in rows},
            {
                "/usr/local/lib/ai-link-telegram-owner/ai-link-telegram-owner",
                *(f"/usr/local/lib/ai-link-telegram-owner/fleet_marshal_telegram_owner/{name}"
                  for name in ("__init__.py", "app.py", "config.py", "main.py", "rpc.py", "store.py", "telegram.py", "views.py")),
                "/etc/systemd/system/ai-link-telegram-owner.service",
                "/usr/lib/tmpfiles.d/ai-link-telegram-owner.conf",
            },
        )

    def test_installer_is_atomic_fail_closed_and_never_starts_poller(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("atomic-install.py", body)
        self.assertIn('"$poller_preflight"', body)
        self.assertIn('runuser -u ai-link-owner --', body)
        self.assertIn('--check', body)
        self.assertIn('/var/lib/ai-link-owner/rpc', body)
        self.assertNotIn('systemctl enable ', body)
        self.assertNotIn('systemctl start ', body)
        self.assertNotIn('TELEGRAM_BOT_TOKEN=', body)
        self.assertNotIn('OPENAI_API_KEY', body)

    def test_uninstall_preserves_state_and_private_configuration(self):
        body = UNINSTALLER.read_text(encoding="utf-8")
        self.assertIn('"$systemctl_bin" disable --now "$unit"', body)
        self.assertIn('--purge-state) purge_state=1', body)
        self.assertIn('if (( purge_state )); then', body)
        self.assertIn('/var/lib/ai-link-owner-telegram', body)
        self.assertIn('/etc/ai-link/telegram-owner.token', body)
        self.assertIn('/etc/ai-link/telegram-owner.json', body)

    def test_uninstall_disable_failure_is_fatal_before_file_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            rootfs, commands, calls, environment = self._fake_uninstall(Path(directory))
            environment["FAKE_DISABLE_FAIL"] = "1"
            result = self._run_uninstall(rootfs, commands, environment)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((rootfs / "usr/local/lib/ai-link-telegram-owner/payload.py").exists())
            self.assertTrue((rootfs / "etc/systemd/system/ai-link-telegram-owner.service").exists())
            recorded = calls.read_text(encoding="utf-8")
            self.assertIn("disable --now ai-link-telegram-owner.service", recorded)
            self.assertNotIn("daemon-reload", recorded)

    def test_uninstall_proves_disabled_after_successful_disable(self):
        with tempfile.TemporaryDirectory() as directory:
            rootfs, commands, calls, environment = self._fake_uninstall(
                Path(directory), state="residual"
            )
            result = self._run_uninstall(rootfs, commands, environment)
            self.assertEqual(result.returncode, 70, result.stderr)
            self.assertTrue((rootfs / "usr/local/lib/ai-link-telegram-owner/payload.py").exists())
            recorded = calls.read_text(encoding="utf-8")
            self.assertIn("disable --now ai-link-telegram-owner.service", recorded)
            self.assertNotIn("daemon-reload", recorded)

    def test_uninstall_unproven_systemctl_state_is_read_only_refusal(self):
        for state in ("technical", "mystery"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                rootfs, commands, calls, environment = self._fake_uninstall(
                    Path(directory), state=state
                )
                result = self._run_uninstall(rootfs, commands, environment)
                self.assertEqual(result.returncode, 70, result.stderr)
                self.assertTrue((rootfs / "usr/local/lib/ai-link-telegram-owner/payload.py").exists())
                self.assertNotIn("disable", calls.read_text(encoding="utf-8"))

    def test_unsafe_purge_target_refuses_before_any_service_or_file_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rootfs, commands, calls, environment = self._fake_uninstall(root)
            token = rootfs / "etc/ai-link/telegram-owner.token"
            token.unlink()
            token.symlink_to(root / "outside-token")
            result = self._run_uninstall(rootfs, commands, environment, "--purge-state")
            self.assertEqual(result.returncode, 70, result.stderr)
            self.assertFalse(calls.exists())
            self.assertTrue((rootfs / "usr/local/lib/ai-link-telegram-owner/payload.py").exists())
            self.assertTrue((rootfs / "var/lib/ai-link-owner-telegram/state.sqlite3").exists())

    def test_safe_remover_refuses_intermediate_symlink_without_outside_deletion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rootfs, commands, calls, environment = self._fake_uninstall(root)
            shutil.rmtree(rootfs / "usr/local/lib")
            outside = root / "outside-lib/ai-link-telegram-owner"
            outside.mkdir(parents=True)
            valuable = outside / "valuable"
            valuable.write_text("keep", encoding="utf-8")
            (rootfs / "usr/local/lib").symlink_to(outside.parent)
            result = self._run_uninstall(rootfs, commands, environment)
            self.assertEqual(result.returncode, 70, result.stderr)
            self.assertTrue(valuable.exists())
            self.assertFalse(calls.exists())

    def test_safe_remover_mount_identity_mismatch_fails_closed(self):
        module = SourceFileLoader("sidecar_safe_remove_test", str(SAFE_REMOVER)).load_module()
        with tempfile.TemporaryDirectory() as directory:
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                with mock.patch.object(
                    module,
                    "_mount_identity",
                    side_effect=[("mount", 1), ("mount", 2)],
                ):
                    with self.assertRaises(module.Refusal):
                        module._assert_same_mount(descriptor, descriptor, "bind-mounted")
            finally:
                os.close(descriptor)

    def test_safe_remover_linux_requires_provable_mount_identity(self):
        module = SourceFileLoader(
            "sidecar_safe_remove_linux_test", str(SAFE_REMOVER)
        ).load_module()
        with tempfile.TemporaryDirectory() as directory:
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                with mock.patch.object(module.sys, "platform", "linux"), mock.patch(
                    "builtins.open", side_effect=FileNotFoundError
                ):
                    with self.assertRaises(module.Refusal):
                        module._mount_identity(descriptor)
            finally:
                os.close(descriptor)

    def test_uninstall_success_removes_package_and_preserves_private_state(self):
        with tempfile.TemporaryDirectory() as directory:
            rootfs, commands, calls, environment = self._fake_uninstall(Path(directory))
            result = self._run_uninstall(rootfs, commands, environment)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((rootfs / "usr/local/lib/ai-link-telegram-owner").exists())
            self.assertFalse((rootfs / "etc/systemd/system/ai-link-telegram-owner.service").exists())
            self.assertTrue((rootfs / "var/lib/ai-link-owner-telegram/state.sqlite3").exists())
            self.assertTrue((rootfs / "etc/ai-link/telegram-owner.token").exists())
            recorded = calls.read_text(encoding="utf-8")
            self.assertIn("disable --now ai-link-telegram-owner.service", recorded)
            self.assertIn("daemon-reload", recorded)
            self.assertGreaterEqual(recorded.count("is-active ai-link-telegram-owner.service"), 3)
            self.assertGreaterEqual(recorded.count("is-enabled ai-link-telegram-owner.service"), 3)

    def test_explicit_purge_removes_all_preflighted_private_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            rootfs, commands, _calls, environment = self._fake_uninstall(Path(directory))
            result = self._run_uninstall(
                rootfs, commands, environment, "--purge-state"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for logical in (
                "usr/local/lib/ai-link-telegram-owner",
                "var/lib/ai-link-owner-telegram",
                "etc/ai-link/telegram-owner.json",
                "etc/ai-link/telegram-owner.token",
            ):
                self.assertFalse((rootfs / logical).exists(), logical)

    def test_poller_preflight_never_mutates_active_or_enabled_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            systemctl = root / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$*\" >> {str(calls)!r}\n"
                "case \"${FAKE_STATE}:$1\" in\n"
                "  active:is-active) echo active; exit 0;;\n"
                "  active:is-enabled) echo disabled; exit 1;;\n"
                "  enabled:is-active) echo inactive; exit 3;;\n"
                "  enabled:is-enabled) echo enabled; exit 0;;\n"
                "  off:is-active) echo inactive; exit 3;;\n"
                "  off:is-enabled) echo disabled; exit 1;;\n"
                "esac\nexit 64\n",
                encoding="utf-8",
            )
            systemctl.chmod(0o755)
            for state, expected in (("active", 70), ("enabled", 70), ("off", 0)):
                calls.unlink(missing_ok=True)
                result = subprocess.run(
                    [str(POLLER_PREFLIGHT)],
                    env={"PATH": f"{root}:/usr/bin:/bin", "FAKE_STATE": state},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                recorded = calls.read_text(encoding="utf-8")
                self.assertNotIn("disable", recorded)
                self.assertNotIn("stop", recorded)

    def test_poller_preflight_fails_closed_on_technical_and_unknown_states(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            systemctl = root / "systemctl"
            systemctl.write_text(
                "#!/bin/sh\n"
                "case \"${FAKE_STATE}:$1\" in\n"
                "  dbus:is-active|dbus:is-enabled) echo bus-error >&2; exit 1;;\n"
                "  mystery:is-active) echo inactive; exit 3;;\n"
                "  mystery:is-enabled) echo mystery-state; exit 0;;\n"
                "  absent:is-active) echo unknown; exit 4;;\n"
                "  absent:is-enabled) echo not-found; exit 1;;\n"
                "  first:is-active) echo inactive; exit 3;;\n"
                "  first:is-enabled) exit 1;;\n"
                "esac\nexit 64\n",
                encoding="utf-8",
            )
            systemctl.chmod(0o755)
            for state, expected in (
                ("dbus", 70),
                ("mystery", 70),
                ("absent", 0),
                ("first", 0),
            ):
                result = subprocess.run(
                    [str(POLLER_PREFLIGHT)],
                    env={"PATH": f"{root}:/usr/bin:/bin", "FAKE_STATE": state},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, (state, result.stderr))

    def test_full_installer_unproven_safe_state_has_no_side_effect_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "telegram-owner"
            install = source / "install"
            core_install = root / "install"
            commands = root / "commands"
            install.mkdir(parents=True)
            core_install.mkdir()
            commands.mkdir()
            body = INSTALLER.read_text(encoding="utf-8").replace(
                '(( EUID == 0 )) || { echo "installer must run as root" >&2; exit 77; }',
                "true # portable negative test",
            )
            (install / INSTALLER.name).write_text(body, encoding="utf-8")
            shutil.copy2(POLLER_PREFLIGHT, install / POLLER_PREFLIGHT.name)
            shutil.copy2(MANIFEST, install / MANIFEST.name)
            shutil.copy2(ROOT.parent / "install/atomic-install.py", core_install / "atomic-install.py")
            calls = root / "calls"
            for name, script in {
                "systemctl": (
                    "#!/bin/sh\n"
                    f"printf '%s\\n' \"$*\" >> {str(calls)!r}\n"
                    "case \"${FAKE_STATE}:$1\" in\n"
                    " active:is-active) echo active; exit 0;;\n"
                    " active:is-enabled) echo disabled; exit 1;;\n"
                    " enabled:is-active) echo inactive; exit 3;;\n"
                    " enabled:is-enabled) echo enabled; exit 0;;\n"
                    " technical:is-active|technical:is-enabled) exit 1;;\n"
                    " mystery:is-active) echo inactive; exit 3;;\n"
                    " mystery:is-enabled) echo mystery-state; exit 0;;\n"
                    " *:daemon-reload) exit 0;;\n"
                    "esac\nexit 64\n"
                ),
                "getent": "#!/bin/sh\nexit 0\n",
                "id": "#!/bin/sh\necho 'ai-link-owner ai-link'\n",
            }.items():
                path = commands / name
                path.write_text(script, encoding="utf-8")
                path.chmod(0o755)
            for state in ("active", "enabled", "technical", "mystery"):
                calls.unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", str(install / INSTALLER.name)],
                    env={
                        "PATH": f"{commands}:/usr/bin:/bin",
                        "FAKE_STATE": state,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 70, (state, result.stderr))
                recorded = calls.read_text(encoding="utf-8").splitlines()
                self.assertEqual(
                    recorded,
                    [
                        "is-active ai-link-telegram-owner.service",
                        "is-enabled ai-link-telegram-owner.service",
                    ],
                )

    def test_unit_is_split_owner_and_has_no_token_environment(self):
        unit = (ROOT / "systemd/ai-link-telegram-owner.service").read_text()
        self.assertIn("User=ai-link-owner", unit)
        self.assertIn("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", unit)
        self.assertNotIn("TELEGRAM_BOT_TOKEN=", unit)
        self.assertNotIn(".token", unit)

    def test_launcher_puts_core_on_sys_path_before_importing_ai_link(self):
        launcher = (ROOT / "ai-link-telegram-owner").read_text(encoding="utf-8")
        self.assertLess(
            launcher.index('"/usr/local/lib/ai-link"'),
            launcher.index("from fleet_marshal_telegram_owner.main import main"),
        )

    def test_migration_exports_only_bot_token_and_numeric_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project.env"
            global_env = root / "global.env"
            project.write_text("TELEGRAM_BOT_TOKEN=your_bot_token_here\n")
            global_env.write_text("TELEGRAM_BOT_TOKEN=123:secret\nALLOWED_USER_IDS=1234567890\nOPENAI_API_KEY=must-not-copy\n")
            project.chmod(0o600)
            global_env.chmod(0o600)
            result = subprocess.run(
                [str(ROOT / "cutover/migrate_config.py"), "export-old", "--project-env", str(project), "--global-env", str(global_env)],
                capture_output=True,
                check=True,
                env={"PATH": "/usr/bin:/bin"},
            )
            self.assertIn(b"123:secret", result.stdout)
            self.assertIn(b"1234567890", result.stdout)
            self.assertNotIn(b"must-not-copy", result.stdout)
            self.assertNotIn(b"OPENAI", result.stdout)

    def test_identity_transport_failure_never_exposes_token(self):
        module = SourceFileLoader(
            "ai_link_owner_migrate_test", str(ROOT / "cutover/migrate_config.py")
        ).load_module()
        secret = "123:never-print-this"
        failure = urllib.error.URLError(
            f"https://api.telegram.org/bot{secret}/getMe"
        )
        with mock.patch.object(module.urllib.request, "urlopen", side_effect=failure):
            with self.assertRaises(SystemExit) as caught:
                module.telegram_identity(secret)
        self.assertNotIn(secret, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
