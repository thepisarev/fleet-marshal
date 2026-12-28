"""Regression checks against the worker's shipped finalization functions."""
import hashlib
import json
import re
import subprocess

from . import test_pro_start_lifecycle as lifecycle
from .harness import PACKAGE_ROOT, TempCase
from .test_endpoints import CODEX_ENDPOINT


class FinalizerTests(TempCase):
    def setUp(self):
        super().setUp()
        self.directory = self.root / "attempt"
        self.marker = self.directory / "needs-finalize.json"

    def run_functions(self, names, script, *args):
        worker = CODEX_ENDPOINT.read_text()
        functions = []
        for name in names.split():
            body = re.search(rf"^{name}\(\) \{{(?:[^\n]*\}}$|.*?^\}}$)", worker, re.M | re.S)
            self.assertIsNotNone(body, name)
            functions.append(body[0])
        result = subprocess.run(
            ["bash", "-eu", "-c", "\n".join([*functions, "directory=$1", script]),
             "worker", self.directory, *args],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def repository(self):
        fixture = lifecycle.EndpointWriteAssessmentPathTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        return fixture, *fixture.make_repository()

    def test_mixed_patch_survives_staging_but_not_content_changes(self):
        fixture, repo, base, branch = self.repository()
        (repo / "z.txt").write_text("rename this file\n")
        subprocess.run(["git", "add", "z.txt"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "another file"], cwd=repo, check=True)
        base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        (repo / "z.txt").rename(repo / "c.txt")
        (repo / "seed.txt").write_text("tracked\ndiff --git fake header\n")
        (repo / "a.bin").write_bytes(b"\x00binary")
        (repo / "b\n.txt").write_text("a new file\n")
        directory = fixture.root / "attempt"
        initial = fixture.run_assessment(repo, base, branch, [], directory)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        before = json.loads((directory / "assessment.json").read_text())
        marker = directory / "needs-finalize.json"
        initial_patch = (directory / "recovery.patch").read_bytes()
        subprocess.run(["git", "add", "seed.txt", "a.bin", "b\n.txt", "z.txt", "c.txt"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "finalized"], cwd=repo, check=True)
        for case in ("current", "legacy", "tampered"):
            with self.subTest(case=case):
                saved = dict(before)
                if case == "legacy":
                    saved.pop("patch_sections_sha256")
                if case == "tampered":
                    (repo / "a.bin").write_bytes(b"\x00changed")
                    subprocess.run(["git", "commit", "-qam", "rewrite"], cwd=repo, check=True)
                (directory / "recovery.patch").write_bytes(initial_patch)
                marker.write_text(json.dumps(saved))
                # Retain the exact arguments, policy and baseline of the first pass.
                subprocess.run(initial.args, check=True, env=fixture.assessment_environment())
                after = json.loads((directory / "assessment.json").read_text())
                self.assertEqual(after["changed_paths"], before["changed_paths"])
                self.assertNotEqual(before["patch_sha256"], after["patch_sha256"])
                self.assertEqual(after["valid"], case != "tampered")
                self.assertEqual(after["finalizer_preserved_patch"], case != "tampered")
                self.assertEqual(after["patch_sha256"], hashlib.sha256(
                    (directory / "recovery.patch").read_bytes()).hexdigest())

    def test_legacy_staged_rename_survives_resume_and_commit(self):
        fixture, repo, base, branch = self.repository()
        subprocess.run(["git", "mv", "seed.txt", "moved.txt"], cwd=repo, check=True)
        directory = fixture.root / "attempt"
        initial = fixture.run_assessment(repo, base, branch, [], directory)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        saved = json.loads((directory / "assessment.json").read_text())
        patch = subprocess.check_output(["git", "diff", "--binary", "-M", base], cwd=repo)
        self.assertIn(b"rename from seed.txt", patch)
        saved.pop("patch_sections_sha256")
        saved["patch_sha256"] = hashlib.sha256(patch).hexdigest()
        (directory / "recovery.patch").write_bytes(patch)
        (directory / "needs-finalize.json").write_text(json.dumps(saved))

        def assess():
            subprocess.run(initial.args, check=True, env=fixture.assessment_environment())
            return json.loads((directory / "assessment.json").read_text())

        self.assertTrue(assess()["finalizer_preserved_patch"])
        subprocess.run(["git", "commit", "-qm", "finalized"], cwd=repo, check=True)
        self.assertTrue(assess()["valid"])
        (repo / "moved.txt").write_text("different content\n")
        subprocess.run(["git", "commit", "--amend", "-qam", "modified"], cwd=repo, check=True)
        self.assertFalse(assess()["finalizer_preserved_patch"])

    def test_broken_slot_claim_exhausts_retry_budget(self):
        self.directory.mkdir()
        self.marker.write_text(json.dumps({"finalizer_attempts": 0}))
        self.run_functions("json_field atomic_replace record_finalizer_admission run_bounded_finalizer", """
            endpoint_platform=darwin
            admission_wait_seconds=10
            write_finalizer_packet() { :; }
            claim_provider_slot() { echo claim >> "$directory/claims"; return 70; }
            launch_codex_session() { touch "$directory/launched"; }
            for expected in 70 70 75; do
                rc=0
                run_bounded_finalizer || rc=$?
                [[ "$rc" == "$expected" && ! -f "$directory/admission.waiting" ]]
            done
        """)
        state = json.loads(self.marker.read_text())
        self.assertEqual(state["finalizer_attempts"], 2)
        self.assertEqual(state["last_finalizer_admission_error"], 70)
        self.assertEqual((self.directory / "claims").read_text().splitlines(), ["claim"] * 2)
        self.assertFalse((self.directory / "launched").exists())

    def test_fast_finalizer_reaps_sleep_holding_output_pipe(self):
        self.directory.mkdir()
        self.marker.write_text(json.dumps({"finalizer_attempts": 0}))
        # A surviving sleep inherits the pipe and forces the subprocess timeout.
        self.run_functions("json_field record_finalizer_admission watch_provider_timer stop_provider_timer reap_provider_group run_bounded_finalizer", """
            endpoint_platform=linux runner_boot=fixture finalizer_limit=30 max_output_bytes=100
            ai_link_package_root=$2 ai_link_package_name=fleet_marshal
            write_finalizer_packet() { :; }
            launch_codex_session() { exec /usr/bin/python3 -c 'import os,time; os.setsid(); time.sleep(.4)'; }
            process_start_identity() { echo fixture; }
            wait_for_process_group() { :; }
            run_bounded_finalizer
        """, PACKAGE_ROOT)
        self.assertEqual(json.loads(self.marker.read_text())["finalizer_attempts"], 1)

    def test_capacity_refusal_does_not_consume_last_launch(self):
        self.directory.mkdir()
        self.marker.write_text(json.dumps({"finalizer_attempts": 1}))
        self.run_functions("json_field atomic_replace record_finalizer_admission run_bounded_finalizer", """
            endpoint_platform=darwin
            admission_wait_seconds=10
            write_finalizer_packet() { :; }
            claim_provider_slot() { return 75; }
            launch_codex_session() { touch "$directory/launched"; }
            rc=0
            run_bounded_finalizer || rc=$?
            [[ "$rc" == 75 && ! -f "$directory/admission.waiting" ]]
        """)
        state = json.loads(self.marker.read_text())
        self.assertEqual(state["finalizer_attempts"], 1)
        self.assertEqual(state["finalizer_admission_failures"], 1)
        self.assertEqual(state["last_finalizer_admission_error"], 75)
        self.assertFalse((self.directory / "launched").exists())

    def test_recovery_retires_only_verified_promoted_success(self):
        fixture, repo, base, branch = self.repository()
        (repo / "seed.txt").write_text("completed\n")
        subprocess.run(["git", "commit", "-qam", "finalized"], cwd=repo, check=True)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        self.directory.mkdir()
        binding = dict(task_id=fixture.TASK_ID, attempt=1, payload_sha256="a" * 64,
                       base=base, branch=branch)
        self.marker.write_text(json.dumps(dict(binding, state="needs_finalize")))
        for disposition, head in (("failed", commit), ("done", "b" * 40), ("done", commit)):
            with self.subTest(disposition=disposition, head=head):
                meta = dict(binding, state=disposition, commit=head, project="demo",
                            mode="write", exit_code=0, worktree_dirty=False,
                            finalizer_preserved_patch=True)
                (self.directory / "meta.json").write_text(json.dumps(meta))
                state = dict(valid=True, head=head, base=base, branch=branch)
                (self.directory / "worktree-state.json").write_text(json.dumps(state))
                self.run_functions("valid_task_id valid_attempt valid_sha branch_for json_field "
                                   "json_fields_match host_git git_ro reconcile_finalizer_marker recover_attempt", """
                    project=$2 task=$3 attempt=1 payload_sha=$4 project_name=demo
                    ai_link_package_root=$5 ai_link_package_name=fleet_marshal
                    recover_attempt
                """, repo, fixture.TASK_ID, binding["payload_sha256"], PACKAGE_ROOT)
                self.assertEqual(self.marker.exists(), disposition != "done" or head != commit)
