"""Exercise the Linux pair transaction in a temporary node filesystem."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fleet_marshal import linux_node_sweep
from fleet_marshal import claude_pair_transaction as pair, closed_node_agent as install
from fleet_marshal.node_add_protocol import InstallError, parse_enrollment, enrollment_bytes
from .test_marshal_node_add import HOST, PORT, NAME, RELEASE, REPO, key


real_run = subprocess.run


class PairTransactionTests(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        root = Path(contexts.enter_context(tempfile.TemporaryDirectory())).resolve()
        source = Path(install.__file__).resolve().parents[1]
        self.account = None
        self.uid = os.getuid() or 32767
        self.gid = self.uid
        self.commands = []
        self.human = SimpleNamespace(pw_uid=max(1000, self.uid + 1), pw_shell="/bin/bash", pw_dir=str(root / "home/alice"))
        self.fail_reload = False

        def simulated(path, *parts):
            result = Path(path, *parts)
            if result.is_relative_to("/var/lib") or result.is_relative_to("/usr/local") or result.is_relative_to("/etc"):
                return root / result.relative_to("/")
            return result

        def mkdir(path, mode=0o755, created=None):
            if path.exists():
                return
            mkdir(path.parent, created=created)
            path.mkdir(mode=mode)
            if created:
                created(path)

        def get_account(account):
            if account == "alice":
                return self.human
            self.assertEqual(account, pair.ACCOUNT)
            if self.account is None:
                raise KeyError(account)
            return self.account

        def run(cmd, **kwargs):
            self.commands.append(cmd)
            if cmd[0].endswith("useradd"):
                self.account = SimpleNamespace(pw_uid=self.uid, pw_gid=self.gid, pw_dir=str(pair.HOME),
                                               pw_shell=str(pair.COMMAND))
            elif cmd[0] == "userdel":
                self.account = None
            elif cmd[0] == "usermod":
                self.account.pw_shell = cmd[2]
            elif cmd[-1] == "daemon-reload" and self.fail_reload:
                raise OSError("injected failure after linger")

        def publish(path, content, mode):
            if path.exists():
                self.assertEqual(path.read_bytes(), content)
            else:
                path.write_bytes(content)
            path.chmod(mode)

        def clone(account, checkout, repo):
            checkout.mkdir(parents=True)
            (checkout / "README").write_text("pinned source")

        for name in ("HOME", "COMMAND", "RECEIPT", "TOKEN", "DECLARATIONS"):
            contexts.enter_context(patch.object(pair, name, simulated(getattr(pair, name))))
        contexts.enter_context(patch.object(linux_node_sweep, "UNIT_DIR", simulated(linux_node_sweep.UNIT_DIR)))
        self.check_cli = contexts.enter_context(patch.object(install, "ensure_claude_cli"))
        contexts.enter_context(patch.object(install, "Path", side_effect=simulated))
        contexts.enter_context(patch.object(install, "trusted_directory", side_effect=mkdir))
        contexts.enter_context(patch.object(install, "install_exact", side_effect=publish))
        contexts.enter_context(patch.object(os, "geteuid", return_value=0))
        self.token_gid = 0
        actual_fstat = os.fstat

        def token_stat(fd):
            info = actual_fstat(fd)
            if pair.TOKEN.exists() and os.path.samestat(info, pair.TOKEN.stat()):
                return SimpleNamespace(st_uid=0, st_gid=self.token_gid, st_nlink=info.st_nlink,
                                       st_mode=info.st_mode)
            return info

        def chown(fd, uid, gid):
            if pair.TOKEN.exists() and os.path.samestat(actual_fstat(fd), pair.TOKEN.stat()):
                self.assertEqual(uid, 0)
                self.token_gid = gid

        contexts.enter_context(patch.object(os, "fstat", side_effect=token_stat))
        contexts.enter_context(patch.object(os, "fchown", side_effect=chown))
        contexts.enter_context(patch.object(os, "chown"))
        contexts.enter_context(patch.object(pair.pwd, "getpwnam", side_effect=get_account))
        contexts.enter_context(patch.object(pair.subprocess, "run", side_effect=run))
        contexts.enter_context(patch.object(pair.subprocess, "check_output", return_value="inactive"))
        contexts.enter_context(patch.object(pair, "pair_lock", side_effect=nullcontext))
        contexts.enter_context(patch.object(pair, "check_parent"))
        contexts.enter_context(patch.object(pair, "check_mounts"))
        contexts.enter_context(patch.object(pair, "require_idle"))
        contexts.enter_context(patch.object(pair, "checkout_digest", side_effect=pair.tree_digest))
        contexts.enter_context(patch.object(pair, "digest", side_effect=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()))
        contexts.enter_context(patch.object(sys, "path", [str(source / "install"), *sys.path]))
        self.provision = SimpleNamespace(worker_source=lambda: source.parent / "codex-worker",
                                         clone_checkout=clone, check_checkout=lambda *args: None)
        self.transfer = parse_enrollment(enrollment_bytes(
            HOST, PORT, f"ai-link-control:{NAME}-claude ".encode() + key(b"s") + b"\n", key(b"t"),
            node_name=NAME, release_sha=RELEASE, agent="claude"))
        self.root = root
        pair.TOKEN.parent.mkdir(parents=True)
        pair.TOKEN.write_bytes(b"fixture")
        pair.TOKEN.chmod(0o600)
        simulated("/etc/login.defs").write_text("UID_MIN 1000 # local account policy\n")
        simulated("/etc/shells").write_text("/bin/bash\n/usr/sbin/nologin\n")
        self.codex = simulated("/usr/local/libexec/ai-link/ai-link-codex-linux-task")
        self.codex.parent.mkdir(parents=True)
        self.codex.write_bytes(b"sibling")

    def install(self):
        install.install_closed_pair(self.transfer, provision=self.provision, repo=REPO)

    def assert_removed(self):
        self.assertIsNone(self.account)
        self.assertFalse(pair.RECEIPT.exists())
        self.assertFalse(pair.HOME.exists())
        self.assertFalse(pair.COMMAND.exists())
        self.assertFalse((linux_node_sweep.UNIT_DIR / "ai-link-claude-sweep.timer").exists())
        self.assertFalse((self.root / "usr/local/lib/ai-link-claude").exists())
        self.assertFalse((self.root / f"etc/ai-link/node-execution-capabilities/{NAME}.claude.json").exists())
        self.assertEqual(self.codex.read_bytes(), b"sibling")
        self.assertEqual(pair.TOKEN.read_bytes(), b"fixture")
        self.assertIn(["loginctl", "disable-linger", pair.ACCOUNT], self.commands)
        self.assertIn(["systemctl", "stop", f"user@{self.uid}.service"], self.commands)

    def test_test_stand_declaration_survives_pair_removal(self):
        self.transfer = replace(self.transfer, min_mem_available_mib=384)
        declaration = pair.DECLARATIONS / f"{NAME}.claude.resources.json"
        with patch.object(install, "node_resources_path", return_value=declaration):
            self.install()
            self.installed_receipt().uninstall()
        self.assert_removed()
        self.assertEqual(json.loads(declaration.read_bytes()), {"min_mem_available_mib": 384})
        self.assertEqual(stat.S_IMODE(declaration.stat().st_mode), 0o644)

    def test_install_opts_an_existing_test_stand_into_fake_api(self):
        self.transfer = replace(self.transfer, min_mem_available_mib=384, fake_api=True)
        declaration = pair.DECLARATIONS / f"{NAME}.claude.resources.json"
        declaration.parent.mkdir()
        declaration.write_bytes(install.json_bytes({"min_mem_available_mib": 384}))
        declaration.chmod(0o644)
        import marshal_install

        read = marshal_install.read_file

        def read_declaration(path, mode):
            with patch.object(os, "geteuid", return_value=os.getuid()):
                return read(path, mode)

        with (patch.object(install, "node_resources_path", return_value=declaration),
              patch.object(marshal_install, "read_file", read_declaration)):
            self.install()
            with patch.object(pair.PairReceipt, "load", self.installed_receipt):
                self.install()
        self.assertEqual(json.loads(declaration.read_bytes()), {"min_mem_available_mib": 384, "fake_api": True})
        self.assertTrue((pair.COMMAND.parent / "claude-fake-api.py").exists())
        self.installed_receipt().uninstall()
        self.assert_removed()
        self.assertTrue(declaration.exists())

    def test_clone_pinned_git_repository_through_pair_installation(self):
        from marshal_install import Installer

        remote = self.root / "origin"
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="0",
                   GIT_CONFIG_SYSTEM=str(self.root / "gitconfig"),
                   GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="0")

        def git(*args):
            return real_run(["git", "-C", remote, *args], check=True, capture_output=True,
                            env=env).stdout.decode().strip()

        remote.mkdir()
        git("init", "-q")
        (remote / "README").write_text("pinned source")
        git("add", "README")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
        repo = ["sample", REPO[1], git("rev-parse", "HEAD")]
        git("config", "--system", f"url.{remote.as_uri()}.insteadOf", repo[1])

        def account_run(argv, *, input):
            self.assertEqual(argv[:8], ["runuser", "-u", pair.ACCOUNT, "--", "env", "-C",
                                        str(pair.HOME), f"HOME={pair.HOME}"])
            return real_run(argv[8:], cwd=pair.HOME, env=dict(env, HOME=str(pair.HOME)),
                            input=input, capture_output=True)

        provision = Installer(account_run, self.root)
        # A bad pin leaves a real .git directory in staging. Retrying with
        # the fixture pin exercises installation after the complete inverse.
        stderr = io.StringIO()
        with patch.object(sys, "stderr", stderr), self.assertRaisesRegex(InstallError, "Cannot check out"):
            install.install_closed_pair(self.transfer, provision=provision, repo=[*repo[:2], "0" * 40])
        self.assertIn("fatal:", stderr.getvalue())
        self.assert_removed()

        install.install_closed_pair(self.transfer, provision=provision, repo=repo)
        checkout = pair.HOME / "projects" / repo[0]
        self.assertEqual((checkout / "README").read_text(), "pinned source")
        receipt = self.installed_receipt()
        self.assertEqual(receipt.data["checkout_digest"], pair.tree_digest(checkout))
        self.assertEqual(receipt.data["phase"], "installed")
        self.assertNotIn("stage", receipt.data)
        self.assertEqual(list(pair.HOME.glob(".marshal-clone-*")), [])

    def test_failure_after_linger_rolls_back_only_pair(self):
        self.fail_reload = True
        with self.assertRaisesRegex(OSError, "injected failure"):
            self.install()
        self.assert_removed()

    def test_clone_digest_failure_discards_only_staged_checkout(self):
        with patch.object(pair, "checkout_digest", side_effect=OSError("post-clone check failed")):
            with self.assertRaisesRegex(OSError, "post-clone"):
                self.install()
        self.assertIsNone(self.account)
        self.assertFalse(pair.HOME.exists())
        self.assertFalse(pair.RECEIPT.exists())
        self.assertEqual(self.codex.read_bytes(), b"sibling")

    def test_remove_stage_unlinks_links_and_preserves_outside_contents(self):
        pair.HOME.mkdir(parents=True)
        receipt = pair.PairReceipt({})
        stage = receipt.stage(SimpleNamespace(pw_uid=self.uid, pw_gid=self.gid))
        (stage / "outside").symlink_to(self.codex.parent, target_is_directory=True)
        nested = stage / "projects"
        nested.mkdir()
        (nested / "packed-refs").touch(mode=0o444)
        nested.chmod(0o500)
        receipt.remove_stage()
        self.assertFalse(stage.exists())
        self.assertNotIn("stage", self.installed_receipt().data)
        self.assertEqual(self.codex.read_bytes(), b"sibling")

    def test_remove_stage_refuses_replaced_directory(self):
        pair.HOME.mkdir(parents=True)
        receipt = pair.PairReceipt({})
        stage = receipt.stage(SimpleNamespace(pw_uid=self.uid, pw_gid=self.gid))
        stage.rename(stage.with_suffix(".original"))
        stage.mkdir()
        marker = stage / "unrelated"
        marker.touch()
        with self.assertRaisesRegex(InstallError, "identity differs"):
            receipt.remove_stage()
        self.assertTrue(marker.exists())
        self.assertEqual(self.installed_receipt().data, receipt.data)

    def test_uninstall_accepts_only_empty_executor_state_skeleton(self):
        self.install()
        state = pair.HOME / ".local/share" / pair.ACCOUNT
        for name in ("worktrees", "run/task-locks", "tasks"):
            (state / name).mkdir(parents=True)
        data = state / "tasks/saved"
        data.touch()
        with self.assertRaisesRegex(InstallError, "acquired data"):
            self.installed_receipt().uninstall()
        self.assertTrue(data.is_file())
        data.unlink()
        cache = state / "run/health-versions.json"
        cache.symlink_to(data)
        with self.assertRaisesRegex(InstallError, "acquired data"):
            self.installed_receipt().uninstall()
        cache.unlink()
        cache.write_text("{}")  # written by every health probe of the endpoint
        self.installed_receipt().uninstall()
        self.assert_removed()

    def test_installed_uninstaller_loads_the_pair_without_a_checkout(self):
        self.install()
        libexec = pair.COMMAND.parent
        entry = libexec / "uninstall-ai-link-claude"
        self.assertTrue(os.access(entry, os.X_OK))
        # Run the isolated interpreter through the wrapper in a disposable
        # installed tree. An unprivileged invocation reaches the pair's guard.
        if os.getuid() != 0:
            result = real_run([sys.executable, "-IB", str(entry)], cwd=self.root, capture_output=True)
            self.assertEqual(result.returncode, 65, result.stderr)
            self.assertIn(b"Removing a Claude node pair requires root.", result.stderr)
        with patch.object(sys, "argv", [str(entry)]), patch.object(pair.PairReceipt, "load", self.installed_receipt):
            runpy.run_path(str(entry), run_name="__main__")
        self.assert_removed()

    def test_remote_abandon_checks_the_node_receipt_binding(self):
        self.install()
        wrong = replace(self.transfer, transport=key(b"d") + b"\n")
        with patch.object(pair.PairReceipt, "load", self.installed_receipt):
            self.assertEqual(pair.uninstall(enrollment=wrong), "different-enrollment")
            self.assertTrue(pair.RECEIPT.exists())
            self.assertEqual(pair.uninstall(enrollment=self.transfer), "removed")
        self.assertEqual(pair.uninstall(enrollment=self.transfer), "absent")
        self.assert_removed()

    def test_uninstall_protects_home_and_clone(self):
        self.install()
        receipt = pair.PairReceipt(json.loads(pair.RECEIPT.read_bytes()))
        for acquired in (pair.HOME / ".claude/.credentials.json", pair.HOME / ".local/bin",
                         pair.HOME / "projects" / REPO[0] / "extra"):
            acquired.write_bytes(b"fixture")
            with self.assertRaisesRegex(InstallError, "acquired data"):
                receipt.uninstall()
            self.assertEqual(acquired.read_bytes(), b"fixture")
            self.assertTrue(pair.COMMAND.exists())
            acquired.unlink()
        receipt.uninstall()
        self.assert_removed()

    def installed_receipt(self):
        return pair.PairReceipt(json.loads(pair.RECEIPT.read_bytes()))

    def test_root_alias_refused_before_cli_probe(self):
        self.human.pw_uid = 0
        self.transfer = replace(self.transfer, share_login="alice", install_cli=True)
        with self.assertRaisesRegex(InstallError, "separate unprivileged UID"):
            self.install()
        self.check_cli.assert_not_called()
        self.assertIsNone(self.account)
        self.assertFalse(pair.RECEIPT.exists())

    def test_shared_identity_requires_normal_uid_and_login_shell(self):
        executor = SimpleNamespace(pw_uid=40, pw_dir="/var/lib/executor")
        for uid, shell in ((999, "/bin/bash"), (1001, "/usr/sbin/nologin"), (1001, "/bin/other")):
            with self.subTest(uid=uid, shell=shell):
                self.human.pw_uid, self.human.pw_shell = uid, shell
                with self.assertRaisesRegex(InstallError, "ordinary login shell"):
                    install.shared_identity("alice", executor)

    def test_retained_token_is_private_before_userdel_and_rebound_to_new_gid(self):
        self.install()
        self.assertEqual((self.token_gid, stat.S_IMODE(pair.TOKEN.stat().st_mode)), (self.gid, 0o640))
        run = pair.subprocess.run

        def verify_userdel(cmd, **kwargs):
            if cmd[0] == "userdel":
                self.assertEqual((self.token_gid, stat.S_IMODE(pair.TOKEN.stat().st_mode)), (0, 0o600))
            return run(cmd, **kwargs)

        with patch.object(pair.subprocess, "run", side_effect=verify_userdel):
            self.installed_receipt().uninstall()
        self.gid += 1
        self.install()
        self.assertEqual((self.token_gid, stat.S_IMODE(pair.TOKEN.stat().st_mode)), (self.gid, 0o640))
        self.assertEqual(pair.TOKEN.read_bytes(), b"fixture")

    def test_enroll_migrates_token_retained_with_obsolete_gid(self):
        self.token_gid = self.gid + 1
        pair.TOKEN.chmod(0o640)
        self.install()
        self.assertEqual(self.token_gid, self.gid)
        self.assertEqual(stat.S_IMODE(pair.TOKEN.stat().st_mode), 0o640)

    def test_shared_pair_tracks_helper_rule_and_preserves_human_login(self):
        login = Path(self.human.pw_dir) / ".claude/.credentials.json"
        login.parent.mkdir(parents=True)
        login.write_bytes(b"private fixture")
        self.transfer = replace(self.transfer, share_login="alice")
        self.install()
        config = self.root / "etc/ai-link/claude-share-login.json"
        sudoers = self.root / "etc/sudoers.d/ai-link-claude-share-login"
        self.assertEqual(json.loads(config.read_bytes()), {"user": "alice", "uid": self.human.pw_uid,
                                                         "home": self.human.pw_dir})
        self.assertEqual(sudoers.stat().st_mode & 0o777, 0o440)
        self.assertIn(f"ALL=(#{self.human.pw_uid}) NOPASSWD:NOSETENV:", sudoers.read_text())
        self.assertTrue(sudoers.read_text().endswith("ai-link-claude-boundary _shared\n"))
        receipt = self.installed_receipt()
        self.assertIn(str(sudoers), receipt.data["files"])
        self.assertFalse(any(path.startswith(self.human.pw_dir) for path in receipt.data["files"]))
        self.transfer = replace(self.transfer, share_login=None)
        # The temporary fixture owner may differ from root. Only replace the
        # receipt metadata reader; retry must still verify the recorded binding.
        with patch.object(pair.PairReceipt, "load", return_value=receipt):
            with self.assertRaisesRegex(InstallError, "bound to another enrollment"):
                self.install()
        with patch.object(pair, "revoke_shared_access") as revoke:
            receipt.uninstall()
            revoke.assert_called_with(self.uid, self.human.pw_uid)
        self.assertFalse(config.exists())
        self.assertFalse(sudoers.exists())
        self.assertEqual(login.read_bytes(), b"private fixture")
        self.assertNotIn(["userdel", "alice"], self.commands)

    def test_modified_declaration_survives_removal(self):
        self.install()
        receipt = self.installed_receipt()
        receipt.declaration.unlink()
        with self.assertRaisesRegex(InstallError, "Missing installed Claude pair file"):
            receipt.check(home=False)
        receipt.declaration.write_bytes(b'["owner profile"]')
        receipt.check(home=False)
        output = io.StringIO()
        with patch.object(sys, "stderr", output):
            receipt.uninstall()
        self.assertIn(str(receipt.declaration), output.getvalue())
        self.assertEqual(receipt.declaration.read_bytes(), b'["owner profile"]')
        self.assertFalse(pair.RECEIPT.exists())

    def test_manager_stops_before_idle_check_and_login_cleanup(self):
        self.install()
        self.commands.clear()
        with patch.object(pair, "require_idle", side_effect=lambda uid: self.commands.append(["idle"])):
            self.installed_receipt().uninstall()
        stopped = self.commands.index(["systemctl", "stop", f"user@{self.uid}.service"])
        cleanup = next(i for i, cmd in enumerate(self.commands) if cmd[-1] == "_cleanup-logins")
        self.assertLess(stopped, self.commands.index(["idle"]))
        self.assertLess(self.commands.index(["idle"]), cleanup)
        self.assertLess(cleanup, self.commands.index(["userdel", pair.ACCOUNT]))


@unittest.skipUnless(sys.platform == "linux" and Path("/usr/bin/setfacl").exists(), "Linux POSIX ACLs")
class SharedAclTests(unittest.TestCase):
    def test_uninstall_revokes_only_shared_entries(self):
        service = os.getuid()
        human, other = ((service + i) % 65534 for i in (1, 2))
        with tempfile.TemporaryDirectory() as tmp, patch.object(pair, "HOME", Path(tmp)):
            state = pair.HOME / ".local/share" / pair.ACCOUNT
            attempt = state / "worktrees" / ("a" * 36) / "attempt-1"
            attempt.mkdir(parents=True)
            subprocess.run(["setfacl", "-m", f"u:{human}:--x,u:{other}:r-x", state], check=True)
            subprocess.run(["setfacl", "-m", f"u:{human}:rwx,d:u:{human}:rwx,d:u:{service}:rwx", attempt], check=True)
            child = attempt / "file"
            child.touch()
            unaffected = pair.HOME / "untouched"
            unaffected.touch()
            subprocess.run(["setfacl", "-m", f"u:{human}:r--", unaffected], check=True)
            (attempt / "external-link").symlink_to(unaffected)
            pair.revoke_shared_access(service, human)
            for path in (state, attempt, child):
                acl = subprocess.check_output(["getfacl", "-cnp", path], text=True)
                self.assertNotIn(f"user:{human}:", acl)
                self.assertNotIn(f"user:{service}:", acl)
            self.assertIn(f"user:{other}:r-x", subprocess.check_output(["getfacl", "-cnp", state], text=True))
            self.assertIn(f"user:{human}:r--", subprocess.check_output(["getfacl", "-cnp", unaffected], text=True))
