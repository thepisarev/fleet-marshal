"""Repository preflight, drift after approval, naming and worktree provisioning."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE
from fleet_marshal.errors import AiLinkError
from fleet_marshal.events import _validate_target_preflight
from fleet_marshal.gitpreflight import (
    READ_ONLY_GIT_COMMANDS,
    SubprocessGit,
    compare_binding_facts,
    run_preflight,
)
from fleet_marshal.naming import assert_safe_branch, task_branch, task_worktree
from fleet_marshal.provision import WorktreeProvisioner, plan_worktree
from fleet_marshal.registry import canonical_remote, load_registry
from fleet_marshal.util import hash_object, new_task_id, real_path

from .harness import BASE_SHA, OTHER_SHA, REMOTE_HTTPS, REMOTE_SSH, GitRepoCase, TempCase, configure_owner_checkout


EXAMPLE_CHECKOUT = "/home/agent/workspaces/sample-project"


class RemoteIdentityTests(unittest.TestCase):
    def test_transports_of_one_repository_share_an_identity(self):
        identity = canonical_remote(REMOTE_HTTPS, "t")
        self.assertEqual(identity, canonical_remote(REMOTE_SSH, "t"))
        self.assertEqual(identity, canonical_remote("https://github.com/Example/Demo", "t"))
        self.assertEqual(identity, canonical_remote("git@github.com:Example/Demo.GIT", "t"))
        self.assertEqual(identity, "github.com/example/demo")

    def test_different_repositories_do_not_collide(self):
        self.assertNotEqual(
            canonical_remote("https://github.com/example/demo.git", "t"),
            canonical_remote("https://github.com/example/other.git", "t"),
        )

    def test_credential_bearing_and_unsupported_remotes_are_refused(self):
        userinfo = "agent:fixture-password"
        for remote in (
            f"https://{userinfo}@github.com/example/demo.git",
            "file:///tmp/demo",
            "ext::sh -c 'unexpected-command'",
            "https://gitlab.com/example/demo.git",
            "git@github.com:example/demo/extra.git",
        ):
            with self.assertRaises(AiLinkError):
                canonical_remote(remote, "t")


class PreflightTests(TempCase):
    def preflight(self, **overrides):
        registry = load_registry(self.registry_path)
        task_id = new_task_id()
        values = dict(
            repo="demo",
            host=COORDINATOR,
            base_sha=BASE_SHA,
            mode="implement",
            branch=task_branch(task_id),
            worktree=task_worktree(task_id, self.worktree_root),
            git=self.fake_git(),
        )
        values.update(overrides)
        return run_preflight(registry, **values)

    def failures(self, report) -> set[str]:
        return {check.name for check in report.failures()}

    def test_an_unreadable_checkout_is_a_failed_check_not_a_crash(self):
        from unittest.mock import patch

        with patch.object(Path, "is_dir", side_effect=PermissionError("denied")):
            report = self.preflight()
        self.assertIn("repo_path_present", self.failures(report))
        self.assertIn("unreadable", next(
            check.detail for check in report.checks if check.name == "repo_path_present"
        ))

    def test_a_permission_error_from_the_symlink_probe_is_also_bounded(self):
        from unittest.mock import patch

        original = Path.is_symlink

        def permission_only_for_checkout(path):
            if path == self.checkout:
                raise PermissionError("denied\nsecret")
            return original(path)

        with patch.object(Path, "is_symlink", new=permission_only_for_checkout):
            report = self.preflight()
        self.assertIn("repo_path_present", self.failures(report))
        detail = next(
            check.detail for check in report.checks if check.name == "repo_path_present"
        )
        self.assertIn("PermissionError", detail)
        self.assertNotIn("\nsecret", detail)

    def test_a_target_preflight_detail_with_newlines_is_readable(self):
        receipt = {"ok": False, "checks": []}
        _validate_target_preflight(
            {
                "attempt": 1,
                "packet_sha256": "a" * 64,
                "target_host": COORDINATOR,
                "provider": "claude",
                "ok": False,
                "checked_at": "2026-08-13T11:19:29Z",
                "receipt_sha256": hash_object(receipt),
                "receipt": receipt,
                "binding_facts": {},
                "detail": (
                    "git_work_tree: fatal: detected dubious ownership in repository "
                    f"at '{EXAMPLE_CHECKOUT}'\nTo add an exception"
                ),
            }
        )

    def test_a_healthy_checkout_passes_every_check(self):
        report = self.preflight()
        self.assertTrue(report.ok, self.failures(report))
        self.assertEqual(report.facts["canonical_remote"], "github.com/example/demo")

    def test_only_read_only_git_verbs_are_ever_issued(self):
        git = self.fake_git()
        self.preflight(git=git)
        for call in git.calls:
            self.assertIn(call[0], READ_ONLY_GIT_COMMANDS, call)
        self.assertNotIn(
            "fetch", {call[0] for call in git.calls}, "preflight must never touch the network"
        )

    def test_a_mismatched_remote_fails_closed(self):
        report = self.preflight(
            git=self.fake_git(remotes={"origin": "https://github.com/someone/else.git"})
        )
        self.assertIn("remote_matches_registry", self.failures(report))

    def test_a_missing_base_commit_fails_closed(self):
        report = self.preflight(git=self.fake_git(commits=set()))
        self.assertIn("base_sha_available", self.failures(report))

    def test_dirty_state_blocks_a_writing_mode_but_is_only_recorded_for_review(self):
        dirty = self.fake_git(dirty=[" M src/app.ts"])
        writing = self.preflight(git=dirty)
        self.assertIn("checkout_clean", self.failures(writing))
        reading = self.preflight(
            git=self.fake_git(dirty=[" M src/app.ts"]), mode="review", branch=None, worktree=None
        )
        self.assertTrue(reading.ok, self.failures(reading))
        self.assertTrue(reading.facts["worktree_dirty"])

    def test_dirty_source_is_allowed_only_when_bound_to_exact_handoff_archive(self):
        digest = "d" * 64
        dirty = self.preflight(
            git=self.fake_git(dirty=[" M src/app.ts"]),
            handoff_expected_sha256=digest,
        )
        self.assertTrue(dirty.ok, self.failures(dirty))
        self.assertTrue(dirty.facts["worktree_dirty"])
        self.assertEqual(dirty.facts["handoff_expected_sha256"], digest)
        with self.assertRaises(AiLinkError):
            self.preflight(
                git=self.fake_git(dirty=[" M src/app.ts"]),
                handoff_expected_sha256="not-a-digest",
            )

    def test_dirty_source_snapshot_is_explicit_and_does_not_weaken_writes(self):
        report = self.preflight(
            git=self.fake_git(dirty=[" M src/app.ts"]),
            allow_dirty_source=True,
        )
        self.assertTrue(report.ok, self.failures(report))
        self.assertTrue(report.facts["worktree_dirty"])
        self.assertEqual(
            report.facts["source_snapshot_policy"], "exact-base-unchanged"
        )

        ordinary = self.preflight(git=self.fake_git(dirty=[" M src/app.ts"]))
        self.assertIn("checkout_clean", self.failures(ordinary))
        self.assertIsNone(ordinary.facts["source_snapshot_policy"])

    def test_an_existing_branch_or_worktree_is_a_conflict(self):
        task_id = new_task_id()
        branch = task_branch(task_id)
        report = self.preflight(
            branch=branch,
            worktree=task_worktree(task_id, self.worktree_root),
            git=self.fake_git(branches={branch}),
        )
        self.assertIn("task_branch_free", self.failures(report))

        taken = task_worktree(task_id, self.worktree_root)
        taken.mkdir(parents=True)
        report = self.preflight(branch=branch, worktree=taken)
        self.assertIn("task_worktree_free", self.failures(report))

    def test_a_task_worktree_inside_the_normal_checkout_is_refused(self):
        task_id = new_task_id()
        report = self.preflight(
            branch=task_branch(task_id), worktree=self.checkout / "inside" / "here"
        )
        self.assertIn("task_worktree_outside_checkout", self.failures(report))

    def test_scope_entries_cannot_escape_or_traverse_a_symlink(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.checkout / "link").symlink_to(outside)
        report = self.preflight(mode="review", branch=None, worktree=None, scope=["link/secret.txt"])
        self.assertIn("scope_confined", self.failures(report))

    def test_a_conflicting_lease_blocks_a_new_writing_task(self):
        report = self.preflight(conflicting_leases=["task-other"])
        self.assertIn("no_conflicting_lease", self.failures(report))

    def test_a_missing_checkout_reports_rather_than_crashing(self):
        self.checkout.rmdir()
        report = self.preflight()
        self.assertIn("repo_path_present", self.failures(report))
        self.assertFalse(report.facts["base_sha_present"])


class DriftTests(TempCase):
    def test_a_changed_remote_dirty_state_or_path_invalidates_an_approval(self):
        approved = {
            "canonical_remote": "github.com/example/demo",
            "repo_path": "/srv/demo",
            "base_sha_present": True,
            "worktree_dirty": False,
        }
        self.assertEqual(compare_binding_facts(approved, dict(approved)), [])
        for key, value in (
            ("canonical_remote", "github.com/someone/else"),
            ("repo_path", "/srv/other"),
            ("base_sha_present", False),
            ("worktree_dirty", True),
        ):
            observed = {**approved, key: value}
            drift = compare_binding_facts(approved, observed)
            self.assertEqual(len(drift), 1)
            self.assertIn(key, drift[0])

    def test_claim_rechecks_the_approved_source_path_not_the_registry(self):
        # submit --source-path binds an explicit clean checkout; the claim
        # recheck must revisit that exact path even when it differs from the
        # checkout in the registry.
        engine = self.engine()
        side = self.root / "side-checkout"
        side.mkdir()
        report = run_preflight(
            load_registry(self.registry_path),
            repo="demo",
            host=COORDINATOR,
            base_sha=BASE_SHA,
            mode="review",
            branch=None,
            worktree=None,
            git=self.fake_git(),
            repo_path_override=side,
        )
        self.assertTrue(report.ok, [check.name for check in report.failures()])
        approved = self.approved(
            engine,
            mode="review",
            source_host=COORDINATOR,
            source_preflight=report,
            preflight_host=COORDINATOR,
        )
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertNotEqual(claimed.status, "failed", claimed.failure)

    def test_a_repository_that_changes_after_approval_fails_the_claim(self):
        engine = self.engine()
        approved = self.approved(engine)
        engine.git = self.fake_git(remotes={"origin": "https://github.com/someone/else.git"})
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertEqual(claimed.status, "failed")
        self.assertIn("changed after the owner approved", claimed.failure["reason"])

    def test_becoming_dirty_after_approval_fails_the_claim(self):
        engine = self.engine()
        approved = self.approved(engine)
        engine.git = self.fake_git(dirty=[" M src/app.ts"])
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertEqual(claimed.status, "failed")
        self.assertIn("worktree_dirty", claimed.failure["reason"])

    def test_losing_the_base_commit_after_approval_fails_the_claim(self):
        engine = self.engine()
        approved = self.approved(engine)
        engine.git = self.fake_git(commits={OTHER_SHA})
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertEqual(claimed.status, "failed")
        self.assertIn("base_sha_present", claimed.failure["reason"])


class NamingTests(unittest.TestCase):
    def test_names_come_only_from_the_task_uuid(self):
        task_id = new_task_id()
        branch = task_branch(task_id)
        self.assertTrue(branch.startswith("ai-link/"))
        self.assertIn(task_id[len("task-") :], branch)
        self.assertEqual(task_branch(task_id), branch)

    def test_unsafe_branch_names_are_refused(self):
        for name in (
            "ai-link/../escape",
            "ai-link/main",
            "-ai-link/x",
            "ai-link/x.lock",
            "ai-link/a b",
            "refs/heads/ai-link/x",
            "ai-link/x@{1}",
        ):
            with self.assertRaises(AiLinkError):
                assert_safe_branch(name)

    def test_the_worktree_path_stays_under_its_root(self):
        # `real_path` on both sides: macOS reports /tmp as /private/tmp, so the
        # joined and the canonical form are different strings for one directory.
        root = Path(tempfile.gettempdir()) / "ai-link-worktrees"
        path = task_worktree(new_task_id(), root)
        self.assertEqual(path.parent, real_path(root))
        self.assertTrue(path.is_absolute())
        self.assertEqual(path, real_path(path))


class ProvisionTests(TempCase):
    def test_only_implement_provisions_and_the_command_is_read_from_the_base_sha(self):
        task_id = new_task_id()
        plan = plan_worktree(
            mode="implement",
            repo_path=self.checkout,
            branch=task_branch(task_id),
            worktree=task_worktree(task_id, self.worktree_root),
            base_sha=BASE_SHA,
        )
        argv = plan.create_argv()
        self.assertEqual(
            argv[:6],
            ["git", "-C", str(real_path(self.checkout)), "worktree", "add", "--no-track"],
        )
        self.assertEqual(argv[-1], BASE_SHA)
        for verb in ("fetch", "reset", "stash", "merge", "push", "cherry-pick", "rebase"):
            self.assertNotIn(verb, argv)
        self.assertNotIn("-D", plan.teardown_argv())
        self.assertNotIn("branch", plan.teardown_argv())

    def test_read_only_modes_provision_nothing(self):
        for mode in ("ask", "review", "build"):
            self.assertIsNone(
                plan_worktree(
                    mode=mode,
                    repo_path=self.checkout,
                    branch=None,
                    worktree=None,
                    base_sha=BASE_SHA,
                )
            )

    def test_provisioning_inside_the_checkout_or_over_an_existing_path_is_refused(self):
        task_id = new_task_id()
        with self.assertRaises(AiLinkError):
            plan_worktree(
                mode="implement",
                repo_path=self.checkout,
                branch=task_branch(task_id),
                worktree=self.checkout / "wt",
                base_sha=BASE_SHA,
            )
        taken = task_worktree(task_id, self.worktree_root)
        taken.mkdir(parents=True)
        with self.assertRaises(AiLinkError):
            plan_worktree(
                mode="implement",
                repo_path=self.checkout,
                branch=task_branch(task_id),
                worktree=taken,
                base_sha=BASE_SHA,
            )


class RegisteredWorktreeTests(GitRepoCase):
    def test_provision_refuses_an_oversized_base_before_creating_the_branch(self):
        task_id = new_task_id()
        plan = plan_worktree(mode="implement", repo_path=self.checkout, branch=task_branch(task_id),
                             worktree=task_worktree(task_id, self.worktree_root), base_sha=self.base_sha)
        with patch("fleet_marshal.host_git.MAX_CHECKOUT_BYTES", 4096):
            with self.assertRaisesRegex(AiLinkError, "checkout exceeds"):
                WorktreeProvisioner().create(plan)
        self.assertFalse(plan.worktree.exists())
        self.assertEqual(self.git("branch", "--list", plan.branch), "")

    def test_reachability_uses_read_only_loose_and_packed_objects(self):
        admin = self.checkout / ".git"
        git = SubprocessGit()
        for packed in (False, True):
            with self.subTest(packed=packed):
                if packed:
                    subprocess.run(["git", "-C", self.checkout, "gc"], check=True)
                mode = admin.stat().st_mode
                admin.chmod(0o555)
                try:
                    with patch("fleet_marshal.host_git.os.link",
                               side_effect=PermissionError("source must stay read-only")):
                        self.assertTrue(git.source_base_reachable(self.checkout, self.base_sha))
                finally:
                    admin.chmod(mode)

    def test_provision_and_remove_with_owner_config(self):
        witness = configure_owner_checkout(self.checkout, self.root / "hooks")
        task_id = new_task_id()
        plan = plan_worktree(mode="implement", repo_path=self.checkout, branch=task_branch(task_id),
                             worktree=task_worktree(task_id, self.worktree_root), base_sha=self.base_sha)
        provisioner = WorktreeProvisioner()
        with patch.dict(os.environ, HOME=str(self.test_home)):
            provisioner.create(plan)
            self.assertTrue((plan.worktree / "README.md").is_file())
            provisioner.remove(plan)
        self.assertFalse(plan.worktree.exists())
        self.assertFalse(witness.exists())


class SubprocessGitGuardTests(unittest.TestCase):
    def test_the_real_adapter_refuses_every_writing_verb(self):
        git = SubprocessGit()
        for args in (
            ["fetch", "origin"],
            ["push", "origin", "main"],
            ["checkout", "-b", "x"],
            ["worktree", "add", "/tmp/x"],
            ["config", "--unset", "remote.origin.url"],
            ["reset", "--hard"],
        ):
            with self.assertRaises(AiLinkError):
                git.run(args, Path("/tmp"))


if __name__ == "__main__":
    unittest.main()
