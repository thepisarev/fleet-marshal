"""Destructive uninstall semantics, confined to a marked fake root."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from .harness import PACKAGE_ROOT
from .test_manifests import CONTROL_MANIFEST, ENDPOINT_MODULE, PRIVATE, VERIFY_MODULE, variables


INSTALL = PACKAGE_ROOT / "install"
UNINSTALLER = INSTALL / "uninstall-ai-link-control"
SAFE_REMOVE = INSTALL / "safe-uninstall-path.py"


def load_safe_remove():
    spec = importlib.util.spec_from_file_location("fleet_marshal_safe_uninstall", SAFE_REMOVE)
    if spec is None or spec.loader is None:  # pragma: no cover - broken Python install
        raise RuntimeError("cannot load safe uninstall helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

UNITS = (
    "ai-link-control-backup.timer",
    "ai-link-control-backup.service",
    "ai-link-control.service",
    "ai-link-runner.service",
    "ai-link-blob.service",
    "ai-link-blob.socket",
    "ai-link-owner.service",
    "ai-link-owner.socket",
    "ai-link-external-backup.timer",
    "ai-link-external-backup.service",
)
PRIVATE_PROFILE = PRIVATE / "coordinator.json"
SETTINGS = VERIFY_MODULE.settings(
    PRIVATE_PROFILE if PRIVATE_PROFILE.is_file() else None, test_mode=True
)
EXECUTOR_HOME = SETTINGS["executor_home_logical"]
GROK_HOME = SETTINGS["grok_home_logical"]
CLAUDE_HOME = SETTINGS["managed_claude_home_logical"]
REMOVED_ROLES = ("service", "runner", "owner", "agent_gateway", "grok", "managed_claude")
ACCOUNTS = tuple(SETTINGS[f"{role}_user"] for role in REMOVED_ROLES)
GROUPS = tuple(SETTINGS[f"{role}_group"] for role in REMOVED_ROLES) + (
    SETTINGS["client_group"], SETTINGS["blob_group"],
)
EXTENSION = (
    variables(Path(SETTINGS["private_module"]).read_text(encoding="utf-8"))
    if SETTINGS["private_module"] else {}
)
MAC_KEY = f'/root/.ssh/ai-link-{SETTINGS["mac_host"]}'
LINUX_HOST = SETTINGS["linux_host"]
SSH_FILES = (
    MAC_KEY, f"{MAC_KEY}.pub",
    f"{MAC_KEY}-wg", f"{MAC_KEY}-wg.pub", f"{MAC_KEY}-wg-known-hosts",
    f"{MAC_KEY}-b", f"{MAC_KEY}-b.pub", f"{MAC_KEY}-b-known-hosts",
    f"{MAC_KEY}-b-{LINUX_HOST}-known-hosts",
    f"{MAC_KEY}-b-wg", f"{MAC_KEY}-b-wg.pub", f"{MAC_KEY}-b-wg-known-hosts",
) if EXTENSION else ()


class FakeInstall:
    def __init__(self, parent: Path) -> None:
        self.root = parent / "root"
        self.root.mkdir()
        (self.root / ".ai-link-uninstall-test-root").write_text(
            "AI-LINK-UNINSTALL-TEST-ROOT\n", encoding="utf-8"
        )
        self.commands = self.root / "fake-commands"
        self.commands.mkdir()
        self.database = self.root / "fake-account-db"
        (self.database / "accounts").mkdir(parents=True)
        (self.database / "groups").mkdir()
        self.log = self.root / "commands.log"
        self._write_commands()
        self._populate()

    def path(self, logical: str) -> Path:
        return self.root / logical.lstrip("/")

    def _script(self, name: str, body: str) -> None:
        target = self.commands / name
        target.write_text("#!/bin/sh\nset -eu\n" + body, encoding="utf-8")
        target.chmod(0o755)

    def _write_commands(self) -> None:
        self._script(
            "systemctl",
            'printf "systemctl %s\\n" "$*" >> "$AI_LINK_FAKE_LOG"\n'
            'case "$*:${AI_LINK_SIDECAR_STATE:-absent}" in\n'
            '  "is-active --quiet ai-link-telegram-owner.service:active") exit 0;;\n'
            '  "is-enabled ai-link-telegram-owner.service:enabled") echo enabled; exit 0;;\n'
            '  "is-active --quiet ai-link-telegram-owner.service:active-error") exit 1;;\n'
            '  "is-enabled ai-link-telegram-owner.service:enabled-error") exit 1;;\n'
            '  "is-active --quiet ai-link-telegram-owner.socket:active") exit 0;;\n'
            '  "is-enabled ai-link-telegram-owner.socket:enabled") echo enabled; exit 0;;\n'
            '  esac\n'
            'case "$*" in\n'
            '  "is-active --quiet ai-link-telegram-owner."*) exit 3;;\n'
            '  "is-enabled ai-link-telegram-owner."*) echo disabled; exit 1;;\n'
            'esac\n'
            'case "$1:${AI_LINK_CORE_STATE:-ok}" in\n'
            '  "disable:disable-error") exit 1;;\n'
            '  "is-active:active") exit 0;;\n'
            '  "is-active:active-error") exit 1;;\n'
            '  "is-enabled:enabled") echo enabled; exit 0;;\n'
            '  "is-enabled:enabled-error") exit 1;;\n'
            'esac\n'
            'case "$1" in\n'
            '  is-active) exit 3;;\n'
            '  is-enabled) echo disabled; exit 1;;\n'
            'esac\n',
        )
        self._script(
            "getent",
            'case "$1" in\n'
            '  passwd) test -f "$AI_LINK_FAKE_DB/accounts/$2";;\n'
            '  group) test -f "$AI_LINK_FAKE_DB/groups/$2";;\n'
            '  *) exit 2;;\n'
            'esac\n',
        )
        self._script(
            "userdel",
            'printf "userdel %s\\n" "$1" >> "$AI_LINK_FAKE_LOG"\n'
            'rm -f "$AI_LINK_FAKE_DB/accounts/$1"\n',
        )
        self._script(
            "groupdel",
            'printf "groupdel %s\\n" "$1" >> "$AI_LINK_FAKE_LOG"\n'
            'if [ "${AI_LINK_FAIL_GROUP:-}" = "$1" ]; then exit 9; fi\n'
            'rm -f "$AI_LINK_FAKE_DB/groups/$1"\n',
        )

    def _populate(self) -> None:
        for account in ACCOUNTS:
            (self.database / "accounts" / account).touch()
        for group in GROUPS:
            (self.database / "groups" / group).touch()
        for unit in UNITS:
            target = self.path(f"/etc/systemd/system/{unit}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("unit\n", encoding="utf-8")
        for logical in (
            "/usr/local/lib/ai-link/code.py",
            "/usr/local/libexec/ai-link/gateway",
            "/etc/sudoers.d/ai-link-runner",
            *([EXTENSION["private_agent_bin"]] if EXTENSION else []),
            "/usr/local/bin/ai-link",
            f"{EXECUTOR_HOME}/.local/bin/ai-link-remote",
            f"{EXECUTOR_HOME}/.local/bin/ai-link",
            f"{EXECUTOR_HOME}/.local/bin/alink",
            f"{EXECUTOR_HOME}/.agents/skills/ai-link/SKILL.md",
            "/usr/local/sbin/ai-link-backup",
            "/usr/lib/tmpfiles.d/ai-link.conf",
            "/run/ai-link/control.sock",
            "/etc/ai-link/config.json",
            "/etc/ai-link/runner.json",
            "/etc/ai-link/roles.json",
            "/etc/ai-link/registry.json",
            "/etc/ai-link/served-lanes.json",
            "/etc/ai-link/backup.json",
            "/etc/ai-link/agent-capability.key",
            *SSH_FILES,
            "/var/lib/ai-link/control.sqlite3",
            "/var/lib/ai-link-runner/state/cache.json",
            "/var/lib/ai-link-owner/ingress.key",
            "/var/lib/ai-link-owner/rpc/receipt.json",
            "/var/lib/ai-link-agent/.ssh/authorized_keys",
            "/var/lib/ai-link-memory-publications/task/MEMORY.md",
            "/var/lib/ai-link-base-spool/.lock",
            f"{EXECUTOR_HOME}/.local/share/ai-link-agent/agent-capabilities/root.cap",
            f"{GROK_HOME}/.grok/auth.json",
            f"{GROK_HOME}/worktrees/ai-link-review/kept.txt",
            f"{CLAUDE_HOME}/.local/bin/claude",
            f"{CLAUDE_HOME}/.claude.json",
            f"{CLAUDE_HOME}/worktrees/kept.txt",
        ):
            target = self.path(logical)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("private\n", encoding="utf-8")

    def run(
        self,
        *arguments: str,
        fail_group: str = "",
        sidecar_state: str = "",
        core_state: str = "",
    ) -> subprocess.CompletedProcess[str]:
        environment = dict(os.environ)
        environment.update(
            {
                "AI_LINK_FAKE_DB": str(self.database),
                "AI_LINK_FAKE_LOG": str(self.log),
                "AI_LINK_FAIL_GROUP": fail_group,
                "AI_LINK_SIDECAR_STATE": sidecar_state,
                "AI_LINK_CORE_STATE": core_state,
            }
        )
        return subprocess.run(
            [
                "bash",
                str(UNINSTALLER),
                "--test-root",
                str(self.root),
                "--test-command-dir",
                str(self.commands),
                *arguments,
            ],
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )


class SafeRemovalTests(unittest.TestCase):
    def test_marshal_removal_requires_an_install_receipt_for_the_exact_bytes(self):
        helper = load_safe_remove()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logical = "/usr/local/bin/marshal"
            command = root / logical.lstrip("/")
            command.parent.mkdir(parents=True)
            command.write_bytes(b"managed wrapper")
            self.assertEqual(helper.remove(directory, logical), "preserved")
            with self.assertRaises(helper.Refusal):
                helper.remove(directory, logical, check_owned=True)

            receipt = root / "var/lib/ai-link/install-receipt.json"
            receipt.parent.mkdir(parents=True)
            receipt.write_text(json.dumps({
                "files": {logical: hashlib.sha256(command.read_bytes()).hexdigest()}
            }))
            self.assertEqual(helper.remove(directory, logical, check_owned=True), "owned")
            self.assertEqual(helper.remove(directory, logical), "removed")
            self.assertFalse(command.exists())

    def test_every_coordinator_manifest_file_is_covered_by_an_exact_safe_removal_target(self):
        helper = load_safe_remove()
        with tempfile.TemporaryDirectory() as root:
            profiles = [None]
            if PRIVATE_PROFILE.is_file():
                profiles.append(PRIVATE_PROFILE)
            for profile in profiles:
                values = helper.settings(profile, test_mode=True)
                files = {
                    row["target"] for row in VERIFY_MODULE.deployment_rows(
                        CONTROL_MANIFEST, values, test_mode=True
                    )
                    if row["kind"] in {"file", "optional-file"}
                } | {
                    row["target"] for row in ENDPOINT_MODULE.rows(values=values, test_mode=True)
                    if row["host"] == "coordinator"
                }
                trees = {helper.project_path(path, values) for path in helper.TREE_TARGETS}
                for logical in sorted(files):
                    with self.subTest(profile=profile, logical=logical):
                        target = next(
                            (tree for tree in sorted(trees) if logical.startswith(tree + "/")),
                            logical,
                        )
                        self.assertEqual(
                            helper.remove(root, target, values=values, test_mode=True), "absent"
                        )
                for transport in (
                    f"/usr/local/libexec/ai-link/ai-link-{LINUX_HOST}-transport",
                    f"/usr/local/libexec/ai-link/ai-link-{LINUX_HOST}-ssh",
                ):
                    self.assertEqual(transport in files, profile is not None)

    def test_tree_removal_unlinks_an_internal_symlink_without_following_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            outside = Path(directory) / "outside"
            target = root / "var/lib/ai-link"
            target.mkdir(parents=True)
            outside.mkdir()
            secret = outside / "secret"
            secret.write_text("keep\n", encoding="utf-8")
            (target / "escape").symlink_to(outside, target_is_directory=True)
            result = subprocess.run(
                [sys.executable, str(SAFE_REMOVE), "--root", str(root), "/var/lib/ai-link"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(target.exists())
            self.assertEqual(secret.read_text(encoding="utf-8"), "keep\n")

    def test_an_intermediate_symlink_is_a_refusal_and_nothing_outside_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            outside = Path(directory) / "outside"
            (root / "var").mkdir(parents=True)
            (outside / "ai-link").mkdir(parents=True)
            secret = outside / "ai-link/secret"
            secret.write_text("keep\n", encoding="utf-8")
            (root / "var/lib").symlink_to(outside, target_is_directory=True)
            result = subprocess.run(
                [sys.executable, str(SAFE_REMOVE), "--root", str(root), "/var/lib/ai-link"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 70)
            self.assertIn("symlink/non-directory component", result.stderr)
            self.assertEqual(secret.read_text(encoding="utf-8"), "keep\n")

    def test_a_broad_or_unapproved_target_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(SAFE_REMOVE), "--root", directory, "/var/lib"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 70)
            self.assertIn("not an exact", result.stderr)

    def test_a_nested_mount_transition_is_refused_before_recursion(self):
        helper = load_safe_remove()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            target = root / "var/lib/ai-link"
            simulated_external_mount = target / "mounted"
            simulated_external_mount.mkdir(parents=True)
            sentinel = simulated_external_mount / "external-sentinel"
            sentinel.write_text("keep\n", encoding="utf-8")
            foreign_stat = simulated_external_mount.stat()
            foreign_inode = (foreign_stat.st_dev, foreign_stat.st_ino)

            def mocked_mount_identity(descriptor: int) -> tuple[str, int]:
                info = os.fstat(descriptor)
                if (info.st_dev, info.st_ino) == foreign_inode:
                    return ("mnt_id", 202)
                return ("mnt_id", 101)

            stderr = io.StringIO()
            with mock.patch.object(
                helper, "_mount_identity", side_effect=mocked_mount_identity
            ), mock.patch.object(
                sys,
                "argv",
                [str(SAFE_REMOVE), "--root", str(root), "/var/lib/ai-link"],
            ), redirect_stderr(stderr):
                result = helper.main()

            self.assertEqual(result, 70)
            self.assertIn("refusing mount transition", stderr.getvalue())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")
            self.assertTrue(simulated_external_mount.is_dir())


    def test_the_runtime_tree_may_sit_on_its_own_mount_and_stays_fenced_there(self):
        helper = load_safe_remove()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            runtime = root / "run"
            target = runtime / "ai-link"
            (target / "nested").mkdir(parents=True)
            (target / "nested" / "control.sock.lock").write_text("x\n", encoding="utf-8")
            foreign = target / "mounted"
            foreign.mkdir()
            foreign_stat = foreign.stat()
            foreign_inode = (foreign_stat.st_dev, foreign_stat.st_ino)
            runtime_dirs = {
                (info.st_dev, info.st_ino)
                for info in map(Path.stat, (runtime, target, target / "nested", foreign))
            }
            crossing = {"foreign": False}

            def mocked_mount_identity(descriptor: int) -> tuple[str, int]:
                info = os.fstat(descriptor)
                if crossing["foreign"] and (info.st_dev, info.st_ino) == foreign_inode:
                    return ("mnt_id", 303)
                if (info.st_dev, info.st_ino) in runtime_dirs:
                    return ("mnt_id", 202)
                return ("mnt_id", 101)

            stderr = io.StringIO()
            argv = [str(SAFE_REMOVE), "--root", str(root), "/run/ai-link"]
            with mock.patch.object(helper, "_mount_identity", side_effect=mocked_mount_identity), \
                    mock.patch.object(sys, "argv", argv), redirect_stderr(stderr):
                crossing["foreign"] = True
                self.assertEqual(helper.main(), 70)
                self.assertIn("refusing mount transition", stderr.getvalue())
                self.assertTrue(foreign.is_dir())
                crossing["foreign"] = False
                self.assertEqual(helper.main(), 0, stderr.getvalue())
            self.assertFalse(target.exists())
            self.assertTrue(runtime.is_dir())

class UninstallerTests(unittest.TestCase):
    def test_default_uninstall_removes_profile_generated_served_lanes(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = FakeInstall(Path(directory))
            profile = PRIVATE_PROFILE if PRIVATE_PROFILE.is_file() else INSTALL / "coordinator-install.example.json"
            result = fake.run("--profile", str(profile))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(fake.path("/etc/ai-link/served-lanes.json").exists())

    def test_sidecar_artifacts_refuse_before_any_core_mutation(self):
        sidecar_paths = (
            "/etc/systemd/system/ai-link-telegram-owner.service",
            "/etc/systemd/system/ai-link-telegram-owner.socket",
            "/etc/ai-link/telegram-owner.json",
            *([EXTENSION["private_sidecar_config"]] if EXTENSION else []),
            "/usr/local/lib/ai-link-telegram-owner/owner.py",
            "/usr/lib/tmpfiles.d/ai-link-telegram-owner.conf",
            "/var/lib/ai-link-owner-telegram/state.json",
        )
        for logical in sidecar_paths:
            with self.subTest(logical=logical), tempfile.TemporaryDirectory() as directory:
                fake = FakeInstall(Path(directory))
                target = fake.path(logical)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("sidecar\n", encoding="utf-8")
                result = fake.run("--purge-data", "--remove-account")
                self.assertEqual(result.returncode, 70)
                self.assertIn("Telegram-owner sidecar", result.stderr)
                self.assertIn("uninstall-ai-link-telegram-owner", result.stderr)
                self.assertIn("--purge-state", result.stderr)
                self.assertEqual(target.read_text(encoding="utf-8"), "sidecar\n")
                self.assertTrue(fake.path("/var/lib/ai-link/control.sqlite3").exists())
                log = fake.log.read_text(encoding="utf-8")
                self.assertNotIn("disable --now", log)
                self.assertNotIn("userdel ", log)

    def test_active_or_enabled_sidecar_refuses_before_any_core_mutation(self):
        for state in ("active", "enabled"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                fake = FakeInstall(Path(directory))
                result = fake.run(
                    "--purge-data", "--remove-account", sidecar_state=state
                )
                self.assertEqual(result.returncode, 70)
                self.assertIn(f"{state} unit", result.stderr)
                self.assertTrue(fake.path("/var/lib/ai-link/control.sqlite3").exists())
                self.assertNotIn("disable --now", fake.log.read_text(encoding="utf-8"))

    def test_sidecar_systemd_probe_error_refuses_before_any_mutation(self):
        for state in ("active-error", "enabled-error"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                fake = FakeInstall(Path(directory))
                result = fake.run(
                    "--purge-data", "--remove-account", sidecar_state=state
                )
                self.assertEqual(result.returncode, 70)
                self.assertIn("systemd state could not be proved safely", result.stderr)
                self.assertTrue(fake.path("/usr/local/lib/ai-link/code.py").exists())
                self.assertTrue(fake.path("/var/lib/ai-link/control.sqlite3").exists())
                log = fake.log.read_text(encoding="utf-8")
                self.assertNotIn("disable --now", log)
                self.assertNotIn("userdel ", log)

    def test_core_systemd_failures_stop_before_filesystem_mutation(self):
        for state, expected in (
            ("active-error", "systemd preflight failed"),
            ("enabled-error", "systemd preflight failed"),
            ("disable-error", "service stop/disable failed"),
            ("active", "service state is unsafe"),
            ("enabled", "service state is unsafe"),
        ):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                fake = FakeInstall(Path(directory))
                result = fake.run(
                    "--purge-data", "--remove-account", core_state=state
                )
                self.assertEqual(result.returncode, 70)
                self.assertIn(expected, result.stderr)
                self.assertTrue(fake.path("/usr/local/lib/ai-link/code.py").exists())
                self.assertTrue(
                    fake.path("/etc/systemd/system/ai-link-control.service").exists()
                )
                self.assertTrue(fake.path("/var/lib/ai-link/control.sqlite3").exists())
                log = fake.log.read_text(encoding="utf-8")
                self.assertNotIn("daemon-reload", log)
                self.assertNotIn("userdel ", log)
                if state in ("active-error", "enabled-error"):
                    self.assertNotIn(
                        "disable --now", log,
                        "a technical preflight failure must precede service mutation",
                    )

    def test_default_is_recoverable_and_lists_every_preserved_principal(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = FakeInstall(Path(directory))
            result = fake.run()
            self.assertEqual(result.returncode, 0, result.stderr)
            for logical in (
                "/var/lib/ai-link",
                "/var/lib/ai-link-runner",
                "/var/lib/ai-link-owner",
                "/var/lib/ai-link-agent",
                "/var/lib/ai-link-memory-publications",
                "/var/lib/ai-link-base-spool",
                f"{EXECUTOR_HOME}/.local/share/ai-link-agent",
                GROK_HOME,
                CLAUDE_HOME,
            ):
                self.assertTrue(fake.path(logical).is_dir(), logical)
                self.assertIn(logical, result.stdout)
            self.assertTrue(fake.path("/etc/ai-link/backup.json").is_file())
            self.assertTrue(fake.path("/etc/ai-link/agent-capability.key").is_file())
            self.assertTrue(fake.path("/var/lib/ai-link-agent/.ssh/authorized_keys").is_file())
            self.assertEqual(
                fake.path(f"{GROK_HOME}/.grok/auth.json").read_text(encoding="utf-8"),
                "private\n",
            )
            self.assertEqual(
                fake.path(f"{CLAUDE_HOME}/.claude.json").read_text(
                    encoding="utf-8"
                ),
                "private\n",
            )
            self.assertEqual(
                fake.path(f"{CLAUDE_HOME}/.local/bin/claude").read_text(
                    encoding="utf-8"
                ),
                "private\n",
            )
            for logical in SSH_FILES:
                self.assertTrue(fake.path(logical).is_file())
                self.assertEqual(fake.path(logical).read_text(encoding="utf-8"), "private\n")
                self.assertIn(logical, result.stdout)
            self.assertFalse(fake.path("/etc/ai-link/config.json").exists())
            self.assertFalse(fake.path("/usr/local/bin/ai-link").exists())
            self.assertFalse(fake.path(f"{EXECUTOR_HOME}/.local/bin/ai-link").exists())
            self.assertFalse(fake.path(f"{EXECUTOR_HOME}/.local/bin/alink").exists())
            self.assertFalse(
                fake.path(f"{EXECUTOR_HOME}/.agents/skills/ai-link/SKILL.md").exists()
            )
            for account in ACCOUNTS:
                self.assertTrue((fake.database / "accounts" / account).exists())
                self.assertIn(account, result.stdout)
            log = fake.log.read_text(encoding="utf-8")
            self.assertNotIn("userdel ", log)
            self.assertNotIn("groupdel ", log)

    def test_full_purge_removes_all_split_roles_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = FakeInstall(Path(directory))
            result = fake.run("--purge-data", "--remove-account")
            self.assertEqual(result.returncode, 0, result.stderr)
            for logical in (
                "/var/lib/ai-link",
                "/var/lib/ai-link-runner",
                "/var/lib/ai-link-owner",
                "/var/lib/ai-link-agent",
                "/var/lib/ai-link-memory-publications",
                "/var/lib/ai-link-base-spool",
                f"{EXECUTOR_HOME}/.local/share/ai-link-agent",
                GROK_HOME,
                CLAUDE_HOME,
                "/run/ai-link",
                "/etc/ai-link",
                *SSH_FILES,
            ):
                self.assertFalse(fake.path(logical).exists(), logical)
            self.assertEqual(list((fake.database / "accounts").iterdir()), [])
            self.assertEqual(list((fake.database / "groups").iterdir()), [])
            self.assertIn("Full purge complete", result.stdout)

            again = fake.run("--purge-data", "--remove-account")
            self.assertEqual(again.returncode, 0, again.stderr)

    def test_partial_purge_or_account_removal_preserves_external_provider_auth(self):
        for arguments in (("--purge-data",), ("--remove-account",)):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as directory:
                fake = FakeInstall(Path(directory))
                auth_paths = (
                    fake.path(f"{GROK_HOME}/.grok/auth.json"),
                    fake.path(f"{CLAUDE_HOME}/.claude.json"),
                    fake.path(f"{CLAUDE_HOME}/.local/bin/claude"),
                )
                before = {path: path.read_bytes() for path in auth_paths}
                identity_files = tuple(
                    fake.database / "accounts" / account for account in ACCOUNTS
                ) + tuple(fake.database / "groups" / group for group in GROUPS)
                for index, path in enumerate(identity_files):
                    path.write_text(f"stable-identity-{index}\n", encoding="ascii")
                identity_before = {
                    path: (path.stat().st_ino, path.read_bytes()) for path in identity_files
                }
                provider_homes = (
                    fake.path(GROK_HOME),
                    fake.path(CLAUDE_HOME),
                )
                metadata_before = {
                    path: (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode)
                    for path in provider_homes
                }
                result = fake.run(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                for path, body in before.items():
                    self.assertEqual(path.read_bytes(), body, str(path))
                for path, identity in identity_before.items():
                    self.assertEqual(
                        (path.stat().st_ino, path.read_bytes()), identity, str(path)
                    )
                for path, metadata in metadata_before.items():
                    self.assertEqual(
                        (path.stat().st_uid, path.stat().st_gid, path.stat().st_mode),
                        metadata,
                        str(path),
                    )
                self.assertIn(f"preserving {GROK_HOME}", result.stdout)
                self.assertIn(f"preserving {CLAUDE_HOME}", result.stdout)
                self.assertIn(
                    "--purge-data --remove-account", result.stdout
                )
                log = fake.log.read_text(encoding="utf-8")
                self.assertNotIn("userdel ", log)
                self.assertNotIn("groupdel ", log)

    def test_account_or_group_failure_is_reported_as_an_exact_residual(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = FakeInstall(Path(directory))
            result = fake.run(
                "--purge-data", "--remove-account", fail_group="ai-link-owner"
            )
            self.assertEqual(result.returncode, 70)
            self.assertIn("groupdel failed: ai-link-owner", result.stderr)
            self.assertIn("group remains: ai-link-owner", result.stderr)

    def test_fake_root_needs_the_exact_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = FakeInstall(Path(directory))
            (fake.root / ".ai-link-uninstall-test-root").unlink()
            result = fake.run()
            self.assertEqual(result.returncode, 64)
            self.assertIn("lacks the exact", result.stderr)


if __name__ == "__main__":
    unittest.main()
