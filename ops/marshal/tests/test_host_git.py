import os
import stat
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fleet_marshal import host_git


class HostGitTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name).resolve()
        self.tree = self.home / "tree"
        self.tree.mkdir()
        self.env = {"PATH": os.defpath, "HOME": str(self.home)}
        self.trusted("init", "-q")

    def trusted(self, *args):
        return host_git.run_trusted_git(self.tree, *args, env=self.env, capture_output=True,
                                        timeout=5, check=True).stdout

    def task(self, *args, **options):
        return host_git.run_task_git(self.tree, *args, env=self.env, capture_output=True,
                                     timeout=5, **options)

    def test_owner_config_and_global_isolation(self):
        hooks = self.home / "hooks"
        hooks.mkdir()
        witness = self.home / "called"
        hook = hooks / "post-checkout"
        hook.write_text(f'#!/bin/sh\ntouch "{witness}"\n')
        hook.chmod(0o755)
        (self.home / ".gitconfig").write_text("[test]\n  ambient = yes\n")
        keys = {"core.sshCommand": "ssh", "lfs.repositoryformatversion": "0",
                "http.postBuffer": "4096", "core.hooksPath": str(hooks),
                "branch.main.vscode-merge-base": "origin/main", "remote.origin.prune": "true"}
        for key, value in keys.items():
            self.trusted("config", "--local", key, value)
        self.trusted("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                     "commit", "--allow-empty", "-qm", "fixture")
        self.trusted("checkout", "--detach", "HEAD")
        self.assertFalse(witness.exists())
        self.assertEqual(self.trusted("rev-parse", "--show-toplevel").strip(), os.fsencode(self.tree))
        self.assertNotIn(b"test.ambient", self.trusted("config", "--list"))
        self.assertEqual(self.task("status").returncode, 65)

    def test_one_launch_answers_every_question_about_a_base(self):
        self.trusted("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                     "commit", "--allow-empty", "-qm", "fixture")
        head = self.trusted("rev-parse", "HEAD").decode().strip()
        self.trusted("update-ref", "refs/ai-link/import/one", head)
        self.trusted("branch", "taken")
        self.trusted("remote", "add", "origin", "git@github.com:Example-Org/Demo.git")

        def facts(mode, base, branch):
            result = subprocess.run([sys.executable, "-I", host_git.__file__, mode, str(self.tree), base, branch, ""],
                                    env=self.env, capture_output=True, text=True, check=True)
            return dict(line.split("=", 1) for line in result.stdout.splitlines())

        ready = facts("--preflight-facts", head, "free")
        self.assertEqual((ready["base_present"], ready["checkout_within_limits"], ready["branch_available"],
                          ready["remote_identity"], ready["source_dirty"], ready["incremental_have"]),
                         ("true", "true", "true", "github.com/example-org/demo", "false", ""))
        (self.tree / "untracked").touch()
        absent = facts("--preflight-facts", "1" * 40, "taken")
        self.assertEqual((absent["base_present"], absent["branch_available"], absent["source_dirty"],
                          absent["incremental_have"]), ("false", "false", "true", head))
        self.assertEqual(facts("--prepare-facts", "1" * 40, "free")["incremental_have"], "")

    def test_each_command_runs_until_the_first_failure(self):
        result = subprocess.run(
            [sys.executable, "-I", host_git.__file__, "--trusted-each", str(self.tree),
             "config", "demo.first", "a b", ";", "rev-parse", "--verify", "missing", ";", "config", "demo.last", "c"],
            env=self.env, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.trusted("config", "demo.first"), b"a b\n")
        self.assertNotIn(b"demo.last", self.trusted("config", "--list"))

    def test_read_only_snapshot_accepts_a_project_registered_on_demand(self):
        project = self.home / "p-lazy"
        subprocess.run(["/usr/bin/git", "init", "-q", "--template=", str(project)], check=True)
        before = host_git.review_source_snapshot(project)
        self.assertEqual(before, host_git.review_source_snapshot(project))
        (project / "stray").write_text("changed\n")
        self.assertNotEqual(before, host_git.review_source_snapshot(project))
        (project / "stray").unlink()
        (project / ".git" / "HEAD").write_text("ref: refs/heads/other\n")
        self.assertNotEqual(before, host_git.review_source_snapshot(project))
        for broken in ("0" * 39 + "1\n", "ref: refs/tags/missing\n"):
            (project / ".git" / "HEAD").write_text(broken)
            with self.subTest(head=broken), self.assertRaises(subprocess.CalledProcessError):
                host_git.review_source_snapshot(project)
        with self.assertRaises(subprocess.CalledProcessError):
            host_git.review_source_snapshot(self.tree)  # unborn, but the owner's own checkout

    def test_owner_config_cannot_enable_signature_verifiers(self):
        overrides = {"log.showSignature": ("true", b"false"),
                     "gpg.program": ("configured-verifier", b"/dev/null"),
                     "gpg.ssh.program": ("configured-verifier", b"/dev/null"),
                     "gpg.x509.program": ("configured-verifier", b"/dev/null"),
                     "gpg.openpgp.program": ("configured-verifier", b"/dev/null")}
        for key, (local, effective) in overrides.items():
            with self.subTest(key=key):
                self.trusted("config", "--local", key, local)
                self.assertEqual(self.trusted("config", "--get", key).strip(), effective)

    def test_owner_ignore_matches_native_untracked_manifest(self):
        private = self.tree / "nested/.claude/settings.local.json"
        private.parent.mkdir(parents=True)
        private.write_text("{}")
        (self.tree / "visible.txt").touch()
        args = ("ls-files", "--others", "--exclude-standard", "-z")
        for use_xdg in (False, True):
            with self.subTest(use_xdg=use_xdg):
                config = self.home / ("custom-config" if use_xdg else ".config")
                if use_xdg:
                    self.env["XDG_CONFIG_HOME"] = str(config)
                ignore = config / "git/ignore"
                ignore.parent.mkdir(parents=True)
                ignore.write_text("**/.claude/settings.local.json\n")
                native = subprocess.run(["/usr/bin/git", *args], cwd=self.tree,
                                        env=self.env, capture_output=True, check=True)
                self.assertEqual(native.stdout, b"visible.txt\0")
                self.assertEqual(self.trusted(*args), native.stdout)
                self.assertIn(os.fsencode(private.relative_to(self.tree)),
                              self.task(*args, check=True).stdout.split(b"\0"))
                ignore.unlink()

    def test_foreign_uid_trusted_request_refuses_filtered_checkout(self):
        self.trusted("config", "filter.w.clean", "false")
        self.trusted("config", "filter.w.smudge", "false")
        (self.tree / ".git/info/attributes").write_text("* filter=w\n")
        real_stat = Path.stat

        def foreign_checkout(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path == self.tree:
                fields = list(info)
                fields[stat.ST_UID] = info.st_uid + 1
                return os.stat_result(fields)
            return info

        with patch.object(Path, "stat", foreign_checkout):
            for args in (("status", "--porcelain"), ("read-tree", "--reset", "-u", "HEAD")):
                with self.subTest(args=args):
                    result = host_git.run_trusted_git(self.tree, *args, env=self.env, capture_output=True)
                    self.assertEqual(result.returncode, 65)
                    self.assertIn(b"filter.w.clean", result.stderr)

    def test_conditional_trust_requires_owned_registered_worktree_metadata(self):
        workspace = self.home / "workspaces"
        workspace.mkdir()
        self.tree = self.tree.rename(workspace / "demo")
        linked = self.home / "linked"
        self.trusted("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                     "commit", "--allow-empty", "-qm", "fixture")
        self.trusted("worktree", "add", "-q", "--detach", linked)
        self.trusted("config", "core.sshCommand", "ssh")
        admin = self.tree / ".git/worktrees/linked"

        def status(tree=linked, registered=workspace):
            return subprocess.run([sys.executable, "-IB", host_git.__file__,
                                   "--trusted-if-owned-under", registered, tree,
                                   "status", "--porcelain"], env=self.env,
                                  capture_output=True, timeout=5)

        for tree in (self.tree, linked):
            with self.subTest(accepted=tree):
                result = status(tree)
                self.assertEqual(result.returncode, 0, result.stderr)
        other_workspace = self.home / "other"
        other_workspace.mkdir()
        self.assertEqual(status(registered=other_workspace).returncode, 65)
        (admin / "config.worktree").touch()
        for node in (admin, admin / "config.worktree"):
            with self.subTest(writable=node):
                mode = node.stat().st_mode
                try:
                    node.chmod(mode | 0o002)
                    self.assertEqual(status().returncode, 65)
                    # Group write is the owner's only on a user-private group
                    # (umask 002 hosts); a shared group is refused.
                    node.chmod(mode | 0o020)
                    shared = host_git._writable_by_others(node.stat(), os.getuid())
                    self.assertEqual(status().returncode, 65 if shared else 0)
                finally:
                    node.chmod(mode)
        entry = linked / ".git"
        real_lstat = Path.lstat

        def foreign_gitfile(path):
            info = real_lstat(path)
            if path == entry:
                fields = list(info)
                fields[stat.ST_UID] = info.st_uid + 1
                return os.stat_result(fields)
            return info

        with patch.object(Path, "lstat", foreign_gitfile):
            self.assertIsNone(host_git._owned_layout_under(linked, workspace, os.geteuid()))
        target = entry.rename(linked / "original-gitfile")
        entry.symlink_to(target)
        self.assertEqual(status().returncode, 65)

    def test_bound_linked_attempt_uses_only_data_from_registered_config(self):
        linked = self.home / "linked"
        self.trusted("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                     "commit", "--allow-empty", "-qm", "fixture")
        self.trusted("worktree", "add", "-q", "--detach", linked, "HEAD")
        self.trusted("config", "extensions.worktreeConfig", "true")
        self.trusted("config", "core.sshCommand", "ssh")
        self.trusted("config", "filter.custom.clean", "false")
        value = 'quote " and newline\n and slash \\'
        self.trusted("config", "branch.topic.main.remote", value)
        objects = self.tree / ".git/objects"

        def inspect(*args, expected=objects):
            return host_git.run_task_git(linked, *args, expected_alternates=expected,
                                         env=self.env, capture_output=True, timeout=5)

        self.assertEqual(inspect("status", "--porcelain").returncode, 0)
        self.assertEqual(inspect("config", "--get", "branch.topic.main.remote").stdout,
                         value.encode() + b"\n")
        self.assertEqual(inspect("config", "--get", "filter.custom.clean").returncode, 1)
        self.assertEqual(inspect("status", expected=self.home / "different").returncode, 65)
        self.assertEqual(inspect("status", expected=None).returncode, 65)
        host_git.run_trusted_git(linked, "config", "--worktree", "core.sshCommand", "ssh",
                                 env=self.env, capture_output=True, check=True)
        self.assertEqual(inspect("status").returncode, 65)

    def test_private_alternates_match_project_objects_exactly(self):
        alternate = self.tree / ".git/objects/info/alternates"
        project_objects = self.home / "project.git" / "objects"
        project_objects.mkdir(parents=True)
        expected = os.fsencode(project_objects) + b"\n"

        def status():
            return self.task("status", "--porcelain", expected_alternates=project_objects)

        self.assertEqual(status().returncode, 65)
        alternate.write_bytes(expected)
        self.assertEqual(status().returncode, 0)
        self.assertEqual(self.task("status").returncode, 65)
        alternate.write_bytes(expected + expected)
        self.assertEqual(status().returncode, 65)

    def test_git_reads_validated_alternates_snapshot(self):
        project = self.home / "project"
        project.mkdir()

        def project_git(*args, **kwargs):
            return host_git.run_trusted_git(project, *args, env=self.env, capture_output=True,
                                            check=True, timeout=5, **kwargs).stdout

        project_git("init", "-q")
        oid = project_git("hash-object", "-w", "--stdin", input=b"project blob").strip()
        objects = project / ".git/objects"
        alternate = self.tree / ".git/objects/info/alternates"
        alternate.write_bytes(os.fsencode(objects) + b"\n")
        native = host_git.subprocess.run

        def replace_before_exec(argv, **kwargs):
            if "cat-file" in argv:
                alternate.unlink()
            return native(argv, **kwargs)

        with patch.object(host_git.subprocess, "run", side_effect=replace_before_exec):
            result = self.task("cat-file", "blob", oid, expected_alternates=objects)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"project blob")

    def test_legacy_linked_attempt_must_use_the_registered_object_store(self):
        self.trusted("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
                     "commit", "--allow-empty", "-qm", "fixture")
        linked = self.home / "linked"
        self.trusted("worktree", "add", "--detach", str(linked))
        for store, code in ((self.tree / ".git/objects", 0), (self.home / "unrelated", 65)):
            with self.subTest(store=store):
                result = host_git.run_task_git(linked, "rev-parse", "HEAD", env=self.env,
                                               capture_output=True, expected_alternates=store)
                self.assertEqual(result.returncode, code, result.stderr)

    def test_nonregular_files_are_refused_before_git(self):
        for name in (".git/objects/info/alternates", ".git/info/attributes",
                     ".git/index", ".gitattributes", "nested/.gitattributes"):
            with self.subTest(path=name):
                path = self.tree / name
                path.parent.mkdir(exist_ok=True)
                os.mkfifo(path)
                try:
                    self.assertEqual(self.task("status", "--porcelain").returncode, 65)
                finally:
                    path.unlink()
