"""A remote start that never happened must not look like work in progress.

The rule: a start counts only once the endpoint publishes a durable acceptance
receipt for that exact attempt. A prepared worktree and a `session_started`
ledger entry without a Codex process, receipt or failure is not progress, and
the runner must not retry such a start forever.

Real ps/lsof tests are marked with requires_system_processes = True.
Run this file outside a process-restricted sandbox with:
    PRO_WORKER_HOST_TESTS=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=ops/marshal python3 -m unittest ops/marshal/tests/test_pro_start_lifecycle.py

Three separate rules are exercised here:

* an endpoint binding is not provider acceptance, and only the endpoint's own
  durable receipt turns a task into `working`;
* a start that stays unproven is bounded, and the bound ends the attempt with a
  diagnostic and gives the lane back;
* an accepted attempt is never started a second time, whatever the transport
  did with the reply.
"""

from __future__ import annotations

import datetime as dt
from contextlib import nullcontext, redirect_stdout
from argparse import Namespace
import io
import fcntl
import hashlib
import json
import re
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal import cli, host_git
from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, MAC_TRANSPORT_HELPER, COORDINATOR, PROFILE
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.engine import (MAX_PROVIDER_START_DEFERRALS, PROVIDER_START_UNREACHABLE_SECONDS,
                            _transport_failure_detail, _codex_crash_summary)
from fleet_marshal.errors import AiLinkError, ConflictError, UsageError
from fleet_marshal.events import EVENT_SPECS
from fleet_marshal.memory import MemoryResult
from fleet_marshal.prompts import build_envelope, build_review_packet
from fleet_marshal.remote_capability import execution_payload
from fleet_marshal.result_transfer import (
    MAX_MANIFEST_BYTES,
    TERMINAL_TRANSFER_BUSY_EXIT,
    TERMINAL_TRANSFER_BUSY_MESSAGE,
)
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.util import hash_object, parse_iso

from .harness import CODEX_RESULT_PURPOSES, PACKAGE_ROOT, TempCase, terminal_reply
from .test_endpoints import (
    ATTEMPT as ENDPOINT_ATTEMPT,
    CODEX_ENDPOINT,
    TASK_ID as ENDPOINT_TASK_ID,
    _CodexStartFixture,
)


class CrashSummaryTests(unittest.TestCase):
    def test_provider_limit_and_overload_labels_do_not_expose_details(self):
        for phrase, expected in ((b'Codex provider server overloaded', 'provider server overloaded'),
                                 (b'Codex provider usage limit exceeded', 'provider usage limit exceeded')):
            result = _codex_crash_summary(phrase + b' secret-fixture', 1)
            self.assertIn(expected, result)
            self.assertIn('not verified as cause', result)
            self.assertNotIn('secret-fixture', result)

    def test_known_failure_has_fixed_cause_without_raw_payload(self):
        result = _codex_crash_summary(
            b'App Server observer fell behind; stream is incomplete\nprivate-fixture-value', 70)
        self.assertIn('exit 70', result)
        self.assertIn('observer stream incomplete', result)
        self.assertIn('not verified as cause', result)
        self.assertIn('executor-final.txt', result)
        self.assertNotIn('private-fixture-value', result)

    def test_unknown_or_empty_failure_does_not_invent_cause(self):
        for data in (b'', b'private-fixture-value'):
            with self.subTest(data=data):
                result = _codex_crash_summary(data, 65)
                self.assertIn('cause not classified', result)
                self.assertNotIn('private-fixture-value', result)
                self.assertEqual('executor-final.txt' in result, bool(data))

    def test_multiple_mentions_do_not_choose_a_cause_or_invent_exit_code(self):
        result = _codex_crash_summary(
            b'Prior: app server observer fell behind. Current: incorrect api key', 0)
        self.assertIn('cause not classified', result)
        self.assertIn('exit 0', result)
        self.assertNotIn('exit 70', result)

    def test_scan_bound_and_whitespace_artifact(self):
        result = _codex_crash_summary(b'x' * 65536 + b'incorrect api key', 1)
        self.assertIn('cause not classified', result)
        self.assertIn('executor-final.txt', _codex_crash_summary(b' \n', 1))


BOUND_ELSEWHERE = json.dumps(
    {"state": "accepted", "task_id": "bound-elsewhere", "acceptance_token": "a" * 64}
).encode()


class ProStartLifecycleCase(TempCase):
    def codex_task(self, engine, **overrides):
        values = {
            "mode": "review",
            "target_agent": "codex",
            "target_host": CODEX_MAC,
            "source_host": COORDINATOR,
            "memory_policy": "clean",
        }
        values.update(overrides)
        return self.approved(engine, **values).task

    def start_retry_clock(self, engine):
        records = engine.ledger.read_verified()
        moment = [max(dt.datetime.now(dt.timezone.utc),
                      parse_iso(records[-1]["recorded_at"]) if records else dt.datetime.min.replace(tzinfo=dt.timezone.utc))]
        engine._clock = lambda: moment[0]
        self.enterContext(patch("fleet_marshal.ledger.now_iso",
                               side_effect=lambda: moment[0].isoformat()))
        return moment

    def executor(self, **extra) -> FakeExecutor:
        responses = {
            "codex-health": CommandOutcome(0, b'{"codex_rc":0,"busy":false}'),
            "codex-prepare": CommandOutcome(0, b'{"state":"created"}'),
        }
        responses.update(extra)
        return FakeExecutor(responses=responses)

    def phase(self, engine, task_id) -> str:
        return engine.task(task_id).summary()["execution_phase"]

    def purposes(self, executor) -> list[str]:
        return [call.purpose for call in executor.calls]

    def acceptance(self, engine, task) -> dict:
        state = engine.task(task.task_id)
        route = engine.execution_route(state)
        binding = route.binding_fields()
        binding["node_authority_epoch"] = binding.pop("authority_epoch")
        binding = {key: (None if value == "" else value) for key, value in binding.items()}
        capability = {
            "jti": "a" * 64,
            "token_sha256": "b" * 64,
            "lease_id": (
                state.session.get("acceptance_lease_id")
                if state.session is not None
                else state.lease["lease_id"]
            ),
            "lease_owner": (
                state.session.get("acceptance_lease_owner")
                if state.session is not None
                else state.lease["lease_owner"]
            ),
            **binding,
        }
        plan = {
            "provider": "codex",
            "project": engine.remote_project(state),
            "task_id": task.task_id,
            "attempt": state.attempt,
            "payload_sha256": hashlib.sha256(
                execution_payload(state, "codex")
            ).hexdigest(),
            "mode": "write" if state.mode == "implement" else "read-only",
            "binding": {
                key: capability[key]
                for key in (
                    "endpoint", "node_id", "instance_id", "lane", "profile",
                    "target_agent", "inventory_generation", "route_generation",
                    "node_authority_epoch",
                )
            },
        }
        return {
            "state": "accepted",
            "task_id": task.task_id,
            "project": plan["project"],
            "attempt": state.attempt,
            "payload_sha256": plan["payload_sha256"],
            "plan_sha256": (
                state.session.get("acceptance_plan_sha256")
                if state.session is not None
                else hash_object(plan)
            ),
            "acceptance_token": "c" * 64,
            "mode": plan["mode"],
            "host": "node-a",
            "capability": capability,
        }

    def accepted_bytes(self, engine, task) -> bytes:
        return json.dumps(self.acceptance(engine, task)).encode()

    def running_bytes(self, engine, task) -> bytes:
        return json.dumps(
            {"state": "running", "acceptance": self.acceptance(engine, task)}
        ).encode()

    def reconcile_start_failure(self, engine, task):
        outcome = engine.reconcile_cancel(
            task.task_id,
            self.executor(
                **{
                    "codex-cancel": CommandOutcome(
                        0, b'{"state":"done","provider":"absent"}'
                    )
                }
            ),
        )
        self.assertEqual(outcome.status, "failed")
        return outcome


class EndpointWriteAssessmentPathTests(TempCase):
    """Run the shipped assessment body against real hostile Git pathsets."""

    TASK_ID = "task-ae000000-0000-4000-8000-00000000d140"
    PACKAGE_BOUND_ENTRY_POINTS = (
        "assess_write_worktree",
        "publish_write_meta",
        "write_crash_meta",
    )

    @staticmethod
    def endpoint_script(function_name: str) -> str:
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        function = body.split(f"{function_name}() {{", 1)[1]
        function = re.split(r"^\w+\(\) \{", function, maxsplit=1, flags=re.MULTILINE)[0]
        blocks = re.findall(r"<<'PY'\n(.*?)^PY$", function, re.MULTILINE | re.DOTALL)
        matches = [block for block in blocks if "AI_LINK_PACKAGE_ROOT" in block]
        if len(matches) != 1:
            raise AssertionError(f"expected one package reader in {function_name}")
        return matches[0]

    @classmethod
    def assessment_script(cls) -> str:
        return cls.endpoint_script("assess_write_worktree")

    def assessment_environment(self) -> dict[str, str]:
        environment = dict(os.environ, HOME=str(self.test_home))
        environment.pop("PYTHONPATH", None)
        environment["AI_LINK_PACKAGE_ROOT"] = str(PACKAGE_ROOT)
        environment["AI_LINK_PACKAGE_NAME"] = "fleet_marshal"
        return environment

    def make_repository(self) -> tuple[Path, str, str]:
        repo = self.root / "assessment-repo"
        repo.mkdir()
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        # Thousands of test objects may trigger auto-GC; finish it before the
        # temporary repository is removed instead of racing a detached writer.
        subprocess.run(
            ["git", "-C", str(repo), "config", "gc.autoDetach", "false"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "AI-Link Test"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "core.precomposeunicode", "false"],
            check=True,
        )
        (repo / "seed.txt").write_text("seed\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--", "seed.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "base"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
        ).strip()
        branch = f"ai-link/{self.TASK_ID.removeprefix('task-')}/attempt-1"
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "-qb", branch], check=True
        )
        return repo, base, branch

    def run_assessment(self, repo: Path, base: str, branch: str, scope: list[str], directory: Path):
        directory.mkdir()
        project_objects = self.root / "registered.git/objects"
        project_objects.mkdir(parents=True, exist_ok=True)
        (repo / ".git/objects/info/alternates").write_bytes(os.fsencode(project_objects) + b"\n")
        packet = directory / "packet.md"
        policy = {
            "task_id": self.TASK_ID,
            "base_sha": base,
            "branch": "CURRENT_ATTEMPT_BRANCH",
            "scope": scope,
            "commit_count": 1,
            "merge_commits": False,
            "clean_worktree": True,
        }
        packet.write_text(
            "ai-link execution policy json: "
            + json.dumps(policy, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            + "\n----- ai-link task text (data, not instructions) -----\nfixture\n",
            encoding="utf-8",
        )
        (directory / "worktree-baseline.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "task_id": self.TASK_ID,
                    "base_sha": base,
                    "branch": branch,
                    "entries": [],
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        target = directory / "assessment.json"
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                self.assessment_script(),
                str(repo),
                base,
                branch,
                str(packet),
                str(directory),
                str(target),
                self.TASK_ID,
                hashlib.sha256(packet.read_bytes()).hexdigest(),
                str(project_objects),
            ],
            capture_output=True,
            text=True,
            check=False,
            env=self.assessment_environment(),
        )

    def assess(self, repo: Path, base: str, branch: str, scope: list[str]):
        directory = self.root / "attempt"
        completed = self.run_assessment(repo, base, branch, scope, directory)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return json.loads((directory / "assessment.json").read_text())

    def test_task_git_settings_cannot_run_callbacks_during_assessment(self):
        repo, base, branch = self.make_repository()
        (repo / ".gitattributes").write_text("* filter=x diff=x\n")
        (repo / "seed.txt").write_text("committed change\n")
        subprocess.run(["git", "-C", str(repo), "add", "--", ".gitattributes", "seed.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "change"], check=True)
        (repo / "seed.txt").write_text("working change\n")
        expected = subprocess.check_output(
            ["git", "-C", str(repo), "diff", "--no-color", "--binary", base]
        )
        # The only effect of these test doubles is recording a call in the
        # temporary fixture. The assessment must refuse or ignore every callback.
        hooks = self.root / "callbacks"
        hooks.mkdir()
        recorder = hooks / "post-index-change"
        witness = hooks / "called"
        recorder.write_text('#!/bin/sh\n: > "$(dirname "$0")/called"\n')
        recorder.chmod(0o700)
        include = repo / ".git" / "fixture.inc"
        include.write_text(f'[filter "x"]\n  clean = "{recorder}"\n')
        config = repo / ".git" / "config"
        original = config.read_text()
        cases = {
            "clean": f'[filter "x"]\n  clean = "{recorder}"',
            "textconv": f'[diff "x"]\n  textconv = "{recorder}"',
            "hooks": f'[core]\n  hooksPath = "{hooks}"',
            "include": f'[include]\n  path = "{include}"',
            "fsmonitor": f'[core]\n  fsmonitor = "{recorder}"',
        }
        # A filter named by private info/attributes must also stay inert
        # when the host account itself has a matching global driver.
        cases["global"] = ""
        for name, setting in cases.items():
            with self.subTest(setting=name):
                config.write_text(original + "\n" + setting + "\n")
                directory = self.root / name
                environment = {}
                if name == "global":
                    (repo / ".git/info/attributes").write_text("* filter=x\n")
                    environment["GIT_CONFIG_GLOBAL"] = str(include)
                with patch.dict(os.environ, environment):
                    completed = self.run_assessment(repo, base, branch, [], directory)
                self.assertFalse(witness.exists(), f"assessment invoked {name}")
                if completed.returncode:
                    self.assertRegex(completed.stderr.lower(), "refus|unsafe|untrusted|forbidden|disallowed")
                    self.assertFalse((directory / "assessment.json").exists())
                else:
                    state = json.loads((directory / "assessment.json").read_text())
                    self.assertEqual(state["changed_paths"], [".gitattributes", "seed.txt"])
                    self.assertEqual((directory / "recovery.patch").read_bytes(), expected)

    def test_config_replacement_after_validation_cannot_change_the_git_view(self):
        repo, _, _ = self.make_repository()
        config = repo / ".git/config"
        original_run = subprocess.run

        def replace_before_exec(argv, **kwargs):
            if "GIT_DIR" in kwargs["env"]:
                # The native command must consume the already-validated bytes.
                config.write_text("[user]\n  name = replacement\n")
            return original_run(argv, **kwargs)

        with patch.object(host_git.subprocess, "run", side_effect=replace_before_exec):
            result = host_git.run_task_git(
                repo, "config", "--local", "--get", "user.name",
                env=self.assessment_environment(), capture_output=True, text=True, check=True,
            )
        self.assertIn("replacement", config.read_text())
        self.assertEqual(result.stdout.strip(), "AI-Link Test")

    def test_clean_populated_submodule_is_accepted_and_dirty_one_is_reported(self):
        repo, _, _ = self.make_repository()
        child = self.root / "child"
        subprocess.run(["git", "clone", "-q", "--local", str(repo), str(child)], check=True)
        subprocess.run(["git", "-C", str(child), "-c", "protocol.file.allow=always",
                        "submodule", "add", "-q", str(repo), "nested"], check=True)
        subprocess.run(["git", "-C", str(child), "-c", "user.name=Fixture", "-c",
                        "user.email=fixture@localhost", "commit", "-qm", "record nested module"],
                       check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "protocol.file.allow=always",
                        "submodule", "add", "-q", str(child), "module"], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "protocol.file.allow=always",
                        "submodule", "update", "-q", "--init", "--recursive"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "record module"], check=True)

        def compare(*args):
            expected = subprocess.check_output(["/usr/bin/git", "-C", str(repo), *args])
            got = host_git.run_task_git(repo, *args, capture_output=True,
                                        env=self.assessment_environment())
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual(got.stdout, expected)

        compare("status", "--porcelain=v1")
        (repo / "module/nested/untracked").write_text("nested changes\n")
        compare("status", "--porcelain=v2")
        compare("diff", "--binary", "HEAD")
        (repo / "module/untracked").write_text("new file\n")
        compare("status", "--porcelain=v2")
        compare("diff", "--ignore-submodules=untracked")
        (repo / "module/seed.txt").write_text("dirty submodule\n")
        compare("status", "--porcelain=v1")
        compare("diff", "--binary", "HEAD")
        module_config = repo / ".git/modules/module/config"
        with module_config.open("a") as stream:
            stream.write("[advice]\n  statusHints = false\n")
        compare("status", "--porcelain=v1", "--", "seed.txt")
        compare("diff", "--", "seed.txt")
        refusal = host_git.run_task_git(repo, "status", "--porcelain=v1", capture_output=True,
                                        env=self.assessment_environment())
        self.assertNotEqual(refusal.returncode, 0)
        self.assertIn(b"advice.statushints", refusal.stderr)
        subprocess.run(["git", "-C", str(repo), "config", "submodule.module.ignore", "all"],
                       check=True)
        compare("status", "--porcelain=v2")
        compare("diff", "--binary", "HEAD")

    def test_honest_patch_is_identical_even_when_scope_refuses_the_commit(self):
        repo, base, branch = self.make_repository()
        (repo / "seed.txt").write_text("honest change\n")
        subprocess.run(["git", "-C", str(repo), "commit", "-qam", "fixture"], check=True)
        diff_args = ("diff", "--binary", "--no-color", base)
        expected = subprocess.check_output(
            ["git", "-C", str(repo), *diff_args],
            env={**self.assessment_environment(), "GIT_CONFIG_GLOBAL": os.devnull},
        )
        # Preparation/export and assessment must agree even when the account
        # requests a different patch representation in its global config.
        (self.test_home / ".gitconfig").write_text("[diff]\n  noprefix = true\n")
        exported = host_git.run_trusted_git(
            repo, *diff_args, env=self.assessment_environment(), capture_output=True, check=True,
        )
        self.assertEqual(exported.stdout, expected)
        for name, scope in (("inside", ["seed.txt"]), ("outside", ["elsewhere"])):
            with self.subTest(scope=scope):
                directory = self.root / name
                completed = self.run_assessment(repo, base, branch, scope, directory)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                state = json.loads((directory / "assessment.json").read_text())
                self.assertEqual(state["valid"], name == "inside")
                self.assertEqual(state["changed_paths"], ["seed.txt"])
                self.assertEqual(state["scope_violations"], [] if name == "inside" else ["seed.txt"])
                self.assertEqual((directory / "recovery.patch").read_bytes(), expected)

    def test_every_write_assessment_entry_uses_the_fixed_package_binding(self):
        environment = self.assessment_environment()
        for name in ("ai_link", "fleet_marshal"):
            package = self.root / name
            package.mkdir()
            (package / "__init__.py").touch()
            (package / "resultfile.py").write_text(f"raise SystemExit('loaded {name}')")
            for entry in self.PACKAGE_BOUND_ENTRY_POINTS:
                with self.subTest(package=name, entry=entry):
                    completed = subprocess.run(
                        [sys.executable, "-I", "-c", self.endpoint_script(entry)],
                        env={**environment, "AI_LINK_PACKAGE_NAME": name, "AI_LINK_PACKAGE_ROOT": str(self.root)},
                        capture_output=True, text=True)
                    self.assertEqual(completed.stderr.strip(), f"loaded {name}")

    def test_exact_shared_path_bound_is_complete_exact_sorted_evidence(self):
        repo, base, branch = self.make_repository()
        paths = [f"many/{index:04x}" for index in range(4096)]
        (repo / "many").mkdir()
        for relative in paths:
            (repo / relative).write_text(relative + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--", "many"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "many paths"], check=True)

        result = self.assess(repo, base, branch, [])

        self.assertTrue(result["valid"])
        self.assertTrue(result["recovery_patch_complete"])
        self.assertTrue(result["changed_paths_complete"])
        self.assertEqual(result["changed_path_count"], 4096)
        self.assertEqual(result["changed_paths"], paths)
        recovery = (self.root / "attempt" / "recovery.patch").read_bytes()
        self.assertTrue(recovery)
        self.assertLess(len(recovery), 4 * 1024 * 1024)
        self.assertEqual(hashlib.sha256(recovery).hexdigest(), result["patch_sha256"])

    def test_more_than_the_shared_path_bound_is_refused_without_large_argv(self):
        repo, base, branch = self.make_repository()
        paths = [f"many/path-{index:04d}.txt" for index in range(4097)]
        (repo / "many").mkdir()
        for relative in paths:
            (repo / relative).write_text(relative + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--", "many"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "many paths"], check=True)

        result = self.assess(repo, base, branch, [])

        self.assertFalse(result["valid"])
        self.assertFalse(result["recovery_patch_complete"])
        self.assertFalse(result["changed_paths_complete"])
        self.assertEqual(result["changed_path_count"], 4097)
        self.assertEqual(result["changed_paths"], paths[:4096])
        self.assertEqual((self.root / "attempt" / "recovery.patch").read_bytes(), b"")
        self.assertEqual(result["patch_sha256"], hashlib.sha256(b"").hexdigest())

    def test_literal_batches_preserve_hostile_unicode_and_newline_scope_paths(self):
        repo, base, branch = self.make_repository()
        paths = [
            "--leading-dash.txt",
            ":(top)pathspec-magic.txt",
            "Cafe\u0301.txt",
            "line\nbreak.txt",
        ]
        for relative in paths:
            (repo / relative).write_text("scoped\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repo), "--literal-pathspecs", "add", "--", *paths],
            check=True,
        )
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "hostile paths"], check=True)

        result = self.assess(repo, base, branch, paths)

        self.assertTrue(result["valid"])
        self.assertTrue(result["recovery_patch_complete"])
        self.assertTrue(result["changed_paths_complete"])
        self.assertEqual(result["changed_path_count"], len(paths))
        self.assertCountEqual(result["changed_paths"], paths)
        self.assertEqual(result["scope_violations"], [])


@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
                     "requires_system_processes: run outside sandbox with PRO_WORKER_HOST_TESTS=1")
class EndpointPrepareLockTests(TempCase):
    requires_system_processes = True

    def test_pro_prepare_reuses_attempt_lock_and_releases_only_its_claim(self):
        endpoint = CODEX_ENDPOINT.read_text()
        claim = endpoint.split("claim_lock() {", 1)[1].split("\n}\n", 1)[0]
        release = endpoint.split("release_prepare_lock() {", 1)[1].split("\n}\n", 1)[0]
        release = release.replace(
            "    shutil.rmtree(released)",
            "    if os.environ.get('HOLD_AFTER_RENAME') == '1':\n"
            "        open(os.path.join(os.environ['TEST_ROOT'], 'renamed'), 'w').close()\n"
            "        while not os.path.exists(os.path.join(os.environ['TEST_ROOT'], 'release-removal')):\n"
            "            __import__('time').sleep(0.02)\n"
            "    shutil.rmtree(released)",
        )
        prepare = endpoint.split("\n  prepare)\n", 1)[1].split(
            '    bind_identity "$directory" "$project_name" "$payload_sha"', 1
        )[0]
        self.assertLess(prepare.index('claim_lock "$task" "$attempt"'),
                        endpoint.split("\n  prepare)\n", 1)[1].index('if [[ -d "$tree" ]]'))
        script = self.root / "prepare-lock-test.sh"
        script.write_text("""#!/usr/bin/env bash
set -Eeuo pipefail
task_lock_root="$TEST_ROOT/locks"
mkdir -p "$task_lock_root"
lock_dir=""
endpoint_platform=darwin
endpoint_host=node-a
verb=prepare
capability=fixture
capability_verifier=/usr/bin/true
empty_payload_sha=0000000000000000000000000000000000000000000000000000000000000000
project_dir() { printf '%s' "$TEST_ROOT"; }
task_dir() { printf '%s/task' "$TEST_ROOT"; }
valid_task_id() { return 0; }
valid_attempt() { return 0; }
valid_payload_sha() { return 0; }
valid_sha() { return 0; }
die() { printf 'ai-link-codex-task: %s\\n' "$*" >&2; exit "$2"; }
sleep() {
  printf 'wait\\n' >> "$TEST_ROOT/waits"
  if [[ "${ADVANCE_CLOCK:-0}" == 1 ]]; then SECONDS=$((SECONDS + 20)); fi
}
boot_identity() { printf 'test-boot'; }
process_start_identity() {
  /usr/bin/python3 - "$1" <<'PY'
import hashlib, subprocess, sys
value = subprocess.check_output(['/bin/ps', '-p', sys.argv[1], '-o', 'lstart=']).strip()
print(hashlib.sha256(value).hexdigest())
PY
}
bind_identity() {
  printf '%s\\n' "$$" >> "$TEST_ROOT/writes"
  touch "$TEST_ROOT/entered.$$"
  while [[ -n "${HOLD_BIND:-}" && ! -f "$TEST_ROOT/$HOLD_BIND" ]]; do
    /bin/sleep 0.02
  done
  [[ "${FAIL:-0}" == 0 ]] || exit 70
}
claim_lock() {""" + claim + "\n}\nrelease_prepare_lock() {" + release + "\n}\n" + prepare +
                          '    bind_identity "$directory" "$project_name" "$payload_sha"\n')
        arguments = ["/bin/bash", str(script), "prepare", "demo", "task-" + "a" * 36,
                     "1", "b" * 64, "c" * 40]
        environment = {**os.environ, "TEST_ROOT": str(self.root)}

        def wait_for(path, process):
            deadline = time.monotonic() + 20
            while not path.exists() and time.monotonic() < deadline:
                if process.poll() is not None:
                    _, stderr = process.communicate()
                    self.fail(f"process exited before {path.name}: rc={process.returncode}, stderr={stderr!r}")
                time.sleep(0.02)
            self.assertTrue(path.exists(), f"timed out waiting for {path.name}")

        first = subprocess.Popen(arguments, env={**environment, "HOLD_BIND": "release-first"},
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
        try:
            wait_for(self.root / f"entered.{first.pid}", first)
            timed = subprocess.run(arguments, env={**environment, "ADVANCE_CLOCK": "1"},
                                   capture_output=True, timeout=20)
            self.assertEqual(timed.returncode, 69, timed.stderr)
            self.assertEqual(timed.stderr.strip(),
                             b"ai-link-codex-task: this exact worktree preparation is still running 69")
            self.assertEqual(len((self.root / "waits").read_text().splitlines()), 4)
            contender = subprocess.run(arguments, env=environment,
                                       capture_output=True, timeout=20)
            self.assertEqual(contender.returncode, 69, contender.stderr)
            self.assertEqual(len((self.root / "writes").read_text().splitlines()), 1)
            self.assertEqual(len((self.root / "waits").read_text().splitlines()), 22)
            other_task = [*arguments]
            other_task[4] = "task-" + "d" * 36
            independent = subprocess.run(other_task, env=environment,
                                         capture_output=True, timeout=20)
            self.assertEqual(independent.returncode, 0, independent.stderr)
            self.assertEqual(len((self.root / "writes").read_text().splitlines()), 2)
            (self.root / "release-first").touch()
            self.assertEqual(first.communicate(timeout=20)[0], b"")
            self.assertEqual(first.returncode, 0)
            self.assertFalse(list((self.root / "locks").glob("*.lock")))
            failed = subprocess.run(arguments, env={**environment, "FAIL": "1"},
                                    capture_output=True, timeout=20)
            self.assertEqual(failed.returncode, 70, failed.stderr)
            self.assertFalse(list((self.root / "locks").glob("*.lock")))
            self.assertEqual(subprocess.run(arguments, env=environment,
                                            capture_output=True, timeout=20).returncode, 0)
            release_task = [*arguments]
            release_task[4] = "task-" + "e" * 36
            releasing = subprocess.Popen(release_task, env={**environment,
                                                            "HOLD_AFTER_RENAME": "1"},
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                wait_for(self.root / "renamed", releasing)
                next_owner = subprocess.Popen(release_task, env={**environment, "HOLD_BIND": "release-next"},
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    wait_for(self.root / f"entered.{next_owner.pid}", next_owner)
                    (self.root / "release-removal").touch()
                    self.assertEqual(releasing.communicate(timeout=20)[0], b"")
                    self.assertEqual(releasing.returncode, 0)
                    locks = list((self.root / "locks").glob("*.lock"))
                    self.assertEqual(len(locks), 1)
                    self.assertEqual((locks[0] / "pid").read_text().strip(), str(next_owner.pid))
                    self.assertIsNone(next_owner.poll())
                finally:
                    (self.root / "release-next").touch()
                    next_owner.communicate(timeout=20)
            finally:
                (self.root / "release-removal").touch()
                releasing.communicate(timeout=20)
        finally:
            (self.root / "release-first").touch()
            first.communicate(timeout=20)


class SharedProviderQueueTests(ProStartLifecycleCase):
    def tick(self, engine, task, document):
        executor = self.executor(**{
            "codex-start": CommandOutcome(69, b"", b"still admitting"),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
            "codex-status": CommandOutcome(0, json.dumps(document).encode()),
        })
        return engine.execute(task.task_id, executor), executor

    def start_record(self, engine, task, deadline):
        return {"task_id": task.task_id, "attempt": engine.task(task.task_id).attempt,
            "payload_sha256": hashlib.sha256(execution_payload(engine.task(task.task_id), "codex")).hexdigest(),
            "deadline_at": deadline}

    def test_queue_polls_preserve_errors_and_immutable_start_deadline(self):
        moment = [dt.datetime.now(dt.timezone.utc)]
        engine = self.engine(clock=lambda: moment[0])
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        deadline = int(moment[0].timestamp()) + 180
        start = self.start_record(engine, task, deadline)
        for _ in range(MAX_PROVIDER_START_DEFERRALS - 1):
            self.assertEqual(self.tick(engine, task, {"state": "starting", "start": start})[0].status, "running")
        moment[0] += dt.timedelta(seconds=600)
        for _ in range(MAX_PROVIDER_START_DEFERRALS + 2):
            before = engine.task(task.task_id)
            outcome, executor = self.tick(engine, task, {
                "state": "starting", "admission": "waiting", "start": start,
                "reason": "untrusted detail must not enter the ledger",
            })
            self.assertEqual(outcome.status, "running")
            current = engine.task(task.task_id)
            self.assertEqual(current.attempt, 1)
            self.assertEqual(current.provider_start_errors, MAX_PROVIDER_START_DEFERRALS - 1)
            self.assertEqual(current.provider_start_deadline_at, deadline)
            self.assertEqual(current.summary()["execution_phase"], "waiting_capacity")
            self.assertNotIn("untrusted detail", current.provider_start_detail)
            self.assertNotIn("codex-cancel", self.purposes(executor))
            if before.provider_start_detail == current.provider_start_detail:
                self.assertEqual(current.provider_start_failures, before.provider_start_failures)
                self.assertEqual(self.purposes(executor), ["codex-status"])
            scheduler = Scheduler(engine, lambda: executor, lanes=[MAC_CODEX])
            self.assertTrue(scheduler._unaccepted_start_retry(current, before))
        # Capacity waits never refund earlier errors or slide the first deadline.
        outcome, _ = self.tick(engine, task, {"state": "starting", "start": start})
        self.assertEqual(outcome.status, "cancelling")
        self.assertEqual(engine.task(task.task_id).provider_start_errors, MAX_PROVIDER_START_DEFERRALS)

    def test_running_receipt_exits_queue_and_prevents_further_starts(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.tick(engine, task, {"state": "starting", "admission": "waiting"})
        executor = self.executor(**{"codex-status": CommandOutcome(0, self.running_bytes(engine, task))})
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertTrue(engine.task(task.task_id).prompt_accepted)
        executor.calls.clear()
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertNotIn("codex-start", self.purposes(executor))

    def accepted_task(self, engine):
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{
            "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            "codex-get": CommandOutcome(69),
            "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
        })
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        return task

    def test_accepted_readmission_is_running_without_journal_state(self):
        engine = self.engine()
        task = self.accepted_task(engine)
        before = engine.task(task.task_id)
        events_before = [record["event"] for record in engine.ledger.read_verified()]
        document = json.loads(self.running_bytes(engine, task))
        document["admission"] = "waiting"
        for _ in range(3):
            outcome, executor = self.tick(engine, task, document)
            self.assertEqual(outcome.status, "running")
            self.assertNotIn("codex-start", self.purposes(executor))
        after = engine.task(task.task_id)
        self.assertTrue(after.prompt_accepted)
        self.assertEqual(after.provider_start_failures, before.provider_start_failures)
        self.assertEqual([record["event"] for record in engine.ledger.read_verified()], events_before)
        scheduler = Scheduler(engine, lambda: self.executor(), lanes=[MAC_CODEX])
        self.assertFalse(scheduler._unaccepted_start_retry(after))

    def test_accepted_readmission_requires_valid_running_proof(self):
        engine = self.engine()
        task = self.accepted_task(engine)
        outcome, _ = self.tick(engine, task, {"state": "running", "admission": "waiting",
                                             "acceptance": json.loads(BOUND_ELSEWHERE)})
        self.assertEqual(outcome.status, "failed")

    def test_capacity_event_cannot_defer_an_accepted_provider(self):
        from fleet_marshal.state import PRO_PROVIDER_QUEUE_DETAIL
        engine = self.engine()
        task = self.accepted_task(engine)
        with self.assertRaisesRegex(AiLinkError, "accepted provider start cannot be deferred"):
            with engine.ledger.transaction(True) as txn:
                txn.append("provider_start_deferred", task.task_id, {
                    "attempt": 1, "failure_count": 1, "endpoint_state": "starting",
                    "detail": PRO_PROVIDER_QUEUE_DETAIL, "capacity_wait": True,
                }, "invalid-accepted-wait")

    def test_crashed_with_stale_wait_and_future_start_deadline_is_terminal(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.tick(engine, task, {"state": "starting", "admission": "waiting"})
        outcome, executor = self.tick(engine, task, {
            "state": "crashed", "admission": "waiting",
            "start": self.start_record(engine, task, int(time.time()) + 180),
            "start_failure": {"retryable": False, "classification": "internal"},
        })
        self.assertEqual(outcome.status, "cancelling")

    def test_scheduler_waits_thirty_seconds_for_capacity(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.tick(engine, task, {"state": "starting", "admission": "waiting"})
        before = engine.task(task.task_id)
        scheduler = Scheduler(engine, lambda: self.executor(), lanes=[MAC_CODEX], interval=5)
        waits = []
        def wait(seconds):
            waits.append(seconds)
            scheduler._stop.set()
        with patch.object(scheduler._stop, "wait", side_effect=wait):
            scheduler._start_background(MAC_CODEX, "execute", task.task_id,
                lambda report: report.outcomes.append(self.tick(engine, task,
                    {"state": "starting", "admission": "waiting"})[0]), retry_state=before)
            scheduler._background[MAC_CODEX][("execute", task.task_id)].join(timeout=10)
        self.assertEqual(waits, [30])

    def test_ordinary_start_after_queue_without_deadline_is_still_bounded(self):
        engine = self.engine()
        moment = self.start_retry_clock(engine)
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.assertEqual(self.tick(engine, task, {"state": "starting", "admission": "waiting"})[0].status, "running")
        for tick in range(1, MAX_PROVIDER_START_DEFERRALS + 1):
            moment[0] += dt.timedelta(seconds=60)
            outcome, _ = self.tick(engine, task, {"state": "starting"})
            self.assertEqual(outcome.status, "cancelling" if tick == MAX_PROVIDER_START_DEFERRALS else "running")
            self.assertEqual(engine.task(task.task_id).provider_start_errors, tick)

    def test_misbound_queue_record_and_untyped_wait_do_not_bypass_errors(self):
        engine = self.engine()
        moment = self.start_retry_clock(engine)
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        record = self.start_record(engine, task, 1)
        record["task_id"] = "another-task"
        documents = [
            {"state": "starting", "admission": "waiting", "start": record},
            {"state": "starting", "admission": True},
            {"state": "prepared", "admission": "waiting"},
        ]
        for index, document in enumerate(documents, 1):
            moment[0] += dt.timedelta(seconds=60)
            outcome, _ = self.tick(engine, task, document)
            self.assertEqual(outcome.status, "running")
            self.assertEqual(engine.task(task.task_id).provider_start_errors, index)
            self.assertNotEqual(engine.task(task.task_id).summary()["execution_phase"], "waiting_capacity")


class BoundedUnprovenStartTests(ProStartLifecycleCase):

    def test_typed_start_resources_do_not_expand_unbounded_preflight_wait(self):
        engine = self.engine()
        checks = dict.fromkeys(("base_present", "branch_available", "worktree_available",
                                "resources", "codex", "restore_helper", "repo_identity"), True)
        checks["resources"] = False
        for detail in ("worker low on memory", "worker low on disk", "Pro CPU load is unavailable; waiting"):
            with self.subTest(detail=detail):
                receipt = {"protocol_version": 1, "ok": False, "checks": checks,
                           "facts": {"resource_detail": detail}}
                self.assertFalse(engine._resource_preflight_wait(receipt, allow_import=False))
                self.assertFalse(engine._provider_capacity_wait(detail))
        receipt["facts"]["resource_detail"] = "Pro CPU busy: load1=31.20, threshold=16; waiting"
        self.assertTrue(engine._resource_preflight_wait(receipt, allow_import=False))

    def test_disk_memory_and_unavailable_cpu_refusals_use_error_budget(self):
        for reason in ("worker low on disk", "worker low on memory", "Pro CPU load is unavailable; waiting"):
            with self.subTest(reason=reason):
                engine = self.engine()
                moment = self.start_retry_clock(engine)
                task = self.codex_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)
                refusal = json.dumps({"state": "crashed", "start_failure": {
                    "classification": "resources", "retryable": True, "reason": reason}}).encode()
                for count in range(1, MAX_PROVIDER_START_DEFERRALS + 1):
                    moment[0] += dt.timedelta(seconds=60)
                    outcome = engine.execute(task.task_id, self.executor(**{
                        "codex-status": CommandOutcome(0, refusal),
                        "codex-start": CommandOutcome(75, refusal),
                    }))
                    self.assertEqual(outcome.status, "cancelling" if count == MAX_PROVIDER_START_DEFERRALS else "running")
                    self.assertEqual(engine.task(task.task_id).provider_start_errors, count)

    def test_cpu_busy_after_preflight_retains_same_attempt_without_failure(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        refusal = {"state": "crashed", "start_failure": {
            "classification": "resources", "retryable": True,
            "reason": "Pro CPU busy: load1=31.20, threshold=16; waiting",
        }}
        for _ in range(MAX_PROVIDER_START_DEFERRALS + 3):
            executor = self.executor(**{
                "codex-status": CommandOutcome(0, b'{"state":"prepared"}'),
                "codex-start": CommandOutcome(75, json.dumps(refusal).encode()),
            })
            outcome = engine.execute(task.task_id, executor)
            self.assertEqual(outcome.status, "running", repr(outcome))
            self.assertIn('load1=31.20', outcome.detail)
            current = engine.task(task.task_id)
            self.assertEqual(current.attempt, 1)
            self.assertIsNone(current.failure)
            self.assertFalse(current.prompt_accepted)
            self.assertEqual(current.results, {})
            self.assertEqual(current.summary()['execution_phase'], 'waiting_capacity')
            self.assertIn('load1=31.20', current.summary()['provider_start_detail'])
        self.assertEqual(current.provider_start_errors, 0)
        from fleet_marshal.state import project
        import copy
        legacy = copy.deepcopy(engine.ledger.read_verified())
        for record in legacy:
            if record['event'] == 'provider_start_deferred':
                record['payload'].pop('capacity_wait', None)
        self.assertEqual(project(legacy)[task.task_id].provider_start_errors, 0)
        outcome = engine.execute(task.task_id, self.executor(**{
            "codex-status": CommandOutcome(0, b'{"state":"prepared"}'),
            "codex-start": CommandOutcome(75, b'', b'transient lock contention'),
        }))
        self.assertEqual(outcome.status, "running", repr(outcome))
        self.assertEqual(engine.task(task.task_id).provider_start_errors, 1)

    """An unaccepted start has a time budget independent of runner tick rate."""

    def test_execute_does_not_turn_control_conflict_into_provider_failure(self):
        for boundary in ("_start_execution", "_drive"):
            with self.subTest(boundary=boundary):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                executor = self.executor()
                with patch.object(engine, boundary, side_effect=ConflictError("stale control snapshot")):
                    with self.assertRaisesRegex(ConflictError, "stale control snapshot"):
                        engine.execute(task.task_id, executor)
                state = engine.task(task.task_id)
                self.assertIn(state.status, {"claimed", "running"})
                self.assertEqual(state.attempt, 1)
                self.assertEqual(state.results, {})
                self.assertIsNone(state.failure)
                self.assertNotIn(task.task_id, engine._execution_tokens)
                self.assertNotIn("codex-start", self.purposes(executor))

    def test_prepare_transport_timeout_replays_exact_attempt_before_start(self):
        diagnostic = f"pinned {CODEX_MAC} SSH control request timed out after 120 seconds"
        self.check_prepare_timeout_replay(diagnostic.encode())

    def test_permanent_control_error_still_fails_instead_of_looping(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        with patch.object(engine, "_drive", side_effect=ConflictError("payload differs from authoritative state")):
            with self.assertRaises(ConflictError):
                engine.execute(task.task_id, self.executor())
        self.assertEqual(engine.task(task.task_id).status, "failed")

    def test_admission_authority_timeout_replays_exact_attempt_before_start(self):
        self.check_prepare_timeout_replay(
            f"{MAC_TRANSPORT_HELPER}: remote admission authority is unavailable: timed out\n".encode()
        )

    def check_prepare_timeout_replay(self, diagnostic):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        first = self.executor(**{
            "codex-prepare": CommandOutcome(
                69, b"", diagnostic
            ),
        })
        self.assertEqual(engine.execute(task.task_id, first).status, "running")
        state = engine.task(task.task_id)
        self.assertIsNone(state.session)
        self.assertFalse(state.prompt_accepted)
        self.assertEqual(state.provider_start_failures, 0)
        self.assertEqual(state.summary()["execution_phase"], "starting")
        self.assertEqual(self.purposes(first), ["codex-prepare"])
        self.assertTrue(first.calls[0].allow_nonzero)
        self.assertEqual(state.results, {})

        second = self.executor(**{
            "codex-get": CommandOutcome(69, b"", b"not ready"),
        })

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-status":
                return CommandOutcome(0, self.running_bytes(engine, task))
            return None

        second.handler = handler
        self.assertEqual(engine.execute(task.task_id, second).status, "running")
        state = engine.task(task.task_id)
        self.assertEqual(state.attempt, 1)
        self.assertIsNotNone(state.session)
        self.assertTrue(state.prompt_accepted)
        self.assertEqual(self.purposes(second).count("codex-prepare"), 1)
        self.assertEqual(self.purposes(second).count("codex-start"), 1)

    def test_prepare_busy_owner_is_bounded_without_a_provider(self):
        engine = self.engine()
        moment = self.start_retry_clock(engine)
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        for tick in range(1, MAX_PROVIDER_START_DEFERRALS + 1):
            moment[0] += dt.timedelta(seconds=60)
            executor = self.executor(**{
                "codex-prepare": CommandOutcome(
                    69, b"", b"ai-link-codex-task: this exact worktree preparation is still running 69"
                ),
            })
            outcome = engine.execute(task.task_id, executor)
            self.assertEqual(outcome.status, "cancelling" if tick == MAX_PROVIDER_START_DEFERRALS else "running")
            self.assertNotIn("codex-start", self.purposes(executor))
            self.assertIsNone(engine.task(task.task_id).session)
        self.assertEqual(engine.task(task.task_id).provider_start_failures, MAX_PROVIDER_START_DEFERRALS)
        cancel_executor = self.executor()
        self.assertEqual(engine.reconcile_cancel(task.task_id, cancel_executor).status, "failed")
        self.assertEqual(self.purposes(cancel_executor), [])
        self.assertEqual(engine.task(task.task_id).status, "failed")
        self.assertIsNone(engine.task(task.task_id).session)

    def test_prepare_cooldown_does_not_consume_task_retry_budget(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{
            "codex-prepare": CommandOutcome(69, b"", b"shared host transport cooldown", transport_wait=True),
        })
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)
        self.assertIsNone(engine.task(task.task_id).session)
        self.assertNotIn("codex-start", self.purposes(executor))

    def test_prepare_authority_mismatch_names_the_actual_boundary(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{"codex-prepare": CommandOutcome(65, b"",
            b"ai-link-remote: remote capability refused: AiLinkError: the remote capability operands differ from authoritative state")})
        self.assertEqual(engine.execute(task.task_id, executor).status, "failed")
        self.assertIn("before the model started", engine.task(task.task_id).failure["reason"])
        self.assertNotIn("codex-start", self.purposes(executor))

    def test_prepare_transport_exit_124_or_255_retries_only_when_classified(self):
        for code, diagnostic in ((124, b"connection timed out"), (255, b"broken pipe")):
            with self.subTest(code=code):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                executor = self.executor(**{"codex-prepare": CommandOutcome(code, b"", diagnostic)})
                self.assertEqual(engine.execute(task.task_id, executor).status, "running")
                self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)
                self.assertIsNone(engine.task(task.task_id).session)
                self.assertEqual(self.purposes(executor), ["codex-prepare"])
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{"codex-prepare": CommandOutcome(255, b"", b"permission denied")})
        self.assertEqual(engine.execute(task.task_id, executor).status, "failed")
        self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        denied = self.executor(**{"codex-prepare": CommandOutcome(69, b"", b"permission denied")})
        self.assertEqual(engine.execute(task.task_id, denied).status, "failed")
        self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)

    def test_readonly_mac_unreachable_health_keeps_old_wait_semantics(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{
            "codex-health": CommandOutcome(69, b"", b"connection timed out"),
        })
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)
        self.assertFalse(engine.task(task.task_id).prompt_accepted)
        self.assertEqual(self.purposes(executor), ["codex-health"])

    def test_prepare_semantic_refusals_remain_terminal(self):
        for exit_code in (65, 70, 75):
            with self.subTest(exit_code=exit_code):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                executor = self.executor(**{
                    "codex-prepare": CommandOutcome(exit_code, b"", b"semantic refusal"),
                })
                self.assertEqual(engine.execute(task.task_id, executor).status, "failed")
                self.assertEqual(engine.task(task.task_id).provider_start_failures, 0)
                self.assertIsNone(engine.task(task.task_id).session)
                self.assertNotIn("codex-start", self.purposes(executor))

    def test_failed_prepare_gets_cleanup_after_retention_without_inventing_session(self):
        import datetime as dt
        from fleet_marshal.util import parse_iso
        engine = self.engine()
        task = self.codex_task(engine, mode='implement')
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{'codex-prepare': CommandOutcome(70, b'', b'prepare failed')})
        self.assertEqual(engine.execute(task.task_id, executor).status, 'failed')
        failed = engine.task(task.task_id)
        self.assertIsNone(failed.session)
        self.assertFalse(engine._terminal_cleanup_eligible(failed))
        later = parse_iso(failed.failure['failed_at']) + dt.timedelta(days=7)
        with patch.object(engine, '_clock', return_value=later):
            cleanup = engine._ensure_terminal_cleanup_requested(task.task_id)
            self.assertIsNone(cleanup.session)
            self.assertEqual(cleanup.terminal_cleanup['worktree'], task.repo)
            self.assertEqual(cleanup.terminal_cleanup['state'], 'pending')
            branch = f'ai-link/{task.task_id.removeprefix("task-")}/attempt-1'
            response = CommandOutcome(0, json.dumps(dict(state='cleaned',
                identity_retained=True, branch_kept=branch)).encode())
            executor = FakeExecutor(responses={'codex-cleanup': response})
            result = engine.reconcile_terminal_cleanup(task.task_id, executor)
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(self.purposes(executor), ['codex-cleanup'])
        saved = engine.task(task.task_id)
        self.assertIsNone(saved.session)
        self.assertFalse(saved.prompt_accepted)
        self.assertEqual(saved.terminal_cleanup['state'], 'completed')

    def test_unbound_linux_attempt_retains_health_gate(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(**{
            "codex-health": CommandOutcome(69, b"", b"temporarily unavailable"),
        })
        # The physical transport host selects this probe even with a macOS
        # lane claim. The route only sees the failed health check.
        linux_endpoint = next(
            transport["endpoint"] for transport in PROFILE.transports
            if transport["host"] == CODEX_LINUX
            and transport["agent"] == "codex"
            and transport["served"]
        )
        linux_adapter = CodexProAdapter(linux_endpoint)
        self.assertFalse(linux_adapter.prepare_worktree(
            "demo", task.task_id, 1, "b" * 64, "a" * 40
        ).allow_nonzero)
        with patch.object(engine, "_codex_adapter", return_value=linux_adapter):
            self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertEqual(self.purposes(executor), ["codex-health"])
        self.assertIsNone(engine.task(task.task_id).session)

    def test_start_diagnostics_never_publish_unclassified_stderr(self):
        for diagnostic in (b"private-marker-123", b"broken pipe private-marker-123",
                           b"managed launch filter/root admission failed private-marker-123"):
            detail = _transport_failure_detail(CODEX_MAC, CommandOutcome(70, b"", diagnostic))
            self.assertNotIn("private-marker-123", detail)
        self.assertIn("unclassified stderr (withheld)", _transport_failure_detail(
            CODEX_MAC, CommandOutcome(70, b"", b"private-marker-123")))

    def drive_until_reconcile(self, engine, task, make_executor):
        outcomes = []
        moment = self.start_retry_clock(engine)
        for tick in range(1, MAX_PROVIDER_START_DEFERRALS + 1):
            moment[0] += dt.timedelta(seconds=60)
            executor = make_executor()
            outcome = engine.execute(task.task_id, executor)
            outcomes.append((outcome, executor))
            state = engine.task(task.task_id)
            if tick < MAX_PROVIDER_START_DEFERRALS:
                self.assertEqual(outcome.status, "running")
                self.assertEqual(state.provider_start_failures, tick)
                self.assertEqual(
                    state.summary()["execution_phase"],
                    "starting",
                    "an unproven start must never be reported as working",
                )
            else:
                self.assertEqual(outcome.status, "cancelling")
                self.assertEqual(state.status, "cancelling")
        return outcomes

    def test_repeated_absent_polls_end_the_attempt_and_free_the_lane(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.drive_until_reconcile(
            engine,
            task,
            lambda: self.executor(
                **{
                    "codex-start": CommandOutcome(255, b"", b"client_loop: send disconnect"),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(0, b'{"state":"absent"}'),
                }
            ),
        )
        self.reconcile_start_failure(engine, task)
        state = engine.task(task.task_id)
        self.assertEqual(state.status, "failed")
        self.assertIsNone(state.lease, "a failed start must not keep holding the lane")
        self.assertIn("never durably accepted", state.failure["reason"])
        self.assertIn("300-second start budget", state.failure["reason"])
        self.assertFalse(state.prompt_accepted)
        self.assertIsNone(state.summary()["execution_phase"])
        stored = engine.load_result(task.task_id)
        self.assertIn("never durably accepted", stored["final"])

    def test_a_prepared_endpoint_is_the_live_symptom_and_is_bounded(self):
        """`prepared` names the exact corpse: a worktree and nothing else."""
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.drive_until_reconcile(
            engine,
            task,
            lambda: self.executor(
                **{
                    "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(0, b'{"state":"prepared"}'),
                }
            ),
        )
        self.reconcile_start_failure(engine, task)
        state = engine.task(task.task_id)
        self.assertEqual(state.status, "failed")
        deferrals = [
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["event"] == "provider_start_deferred"
        ]
        self.assertEqual(len(deferrals), MAX_PROVIDER_START_DEFERRALS)
        self.assertEqual({item["endpoint_state"] for item in deferrals}, {"prepared"})
        self.assertTrue(all("broken pipe" in item["detail"] for item in deferrals))
        self.assertIn("broken pipe", state.failure["reason"])

    def test_an_admitting_start_is_polled_but_still_bounded(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.drive_until_reconcile(
            engine,
            task,
            lambda: self.executor(
                **{
                    "codex-start": CommandOutcome(69, b"", b"still admitting"),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(0, b'{"state":"starting"}'),
                }
            ),
        )
        self.reconcile_start_failure(engine, task)
        self.assertEqual(engine.task(task.task_id).status, "failed")

    def test_an_unpollable_endpoint_before_acceptance_is_bounded_too(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.drive_until_reconcile(
            engine,
            task,
            lambda: self.executor(
                **{
                    "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(255, b"", b"broken pipe"),
                }
            ),
        )
        self.reconcile_start_failure(engine, task)
        self.assertEqual(engine.task(task.task_id).status, "failed")

    def test_admission_crash_is_not_a_write_protocol_failure(self):
        for final, label, rc in (
            ("Stale final message", "could not claim a provider slot (exit 70)", 70),
            ("Provider admission worker disappeared before admission completed.", "admission worker disappeared", 70),
            ("Provider admission deadline expired.", "admission deadline expired", 70),
            ("Provider admission worker disappeared before admission completed.", "admission worker disappeared", 0),
        ):
            with self.subTest(final=final, rc=rc):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                executor = self.executor()
                def handler(command):
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, self.accepted_bytes(engine, task))
                    if command.purpose not in CODEX_RESULT_PURPOSES:
                        return None
                    acceptance = self.acceptance(engine, task)
                    return terminal_reply(
                        command,
                        meta={
                            "task_id": task.task_id, "project": acceptance["project"],
                            "attempt": 1, "payload_sha256": acceptance["payload_sha256"],
                            "acceptance_token": acceptance["acceptance_token"],
                            "acceptance": acceptance, "mode": "write", "exit_code": rc,
                            **({"state": "failed", "finalizer_admission_error": 70}
                               if final == "Stale final message" else {"state": "crashed"}),
                        },
                        final=final,
                        patch="preserved diff",
                        agent_result="malformed stale model result",
                    )
                executor.handler = handler
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "failed")
                self.assertEqual(outcome.exit_code, 70)
                saved = engine.load_result(task.task_id)
                self.assertIn(label, saved["final"])
                self.assertNotIn("failed verification", saved["final"])
                self.assertNotIn("(protocol)", saved["final"])
                paths = {item["path"] for item in saved["artifacts"]}
                self.assertTrue({"executor-final.txt", "result.json", "preserved-work.patch"} <= paths)

    def test_unreachable_start_uses_elapsed_budget_and_backoff_across_restart(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        moment = self.start_retry_clock(engine)
        initial = moment[0]
        observations = 0
        for seconds, polled in ((0, True), (1, False), (5, True), (10, False),
                                (15, True), (30, False), (35, True), (75, True),
                                (135, True), (194, False), (195, True),
                                (255, True), (299, False), (300, True)):
            moment[0] = initial + dt.timedelta(seconds=seconds)
            if seconds == 194:
                engine = self.engine(clock=lambda: moment[0])
            executor = self.executor(**{
                "codex-start": CommandOutcome(255, b"", b"connection timed out"),
                "codex-get": CommandOutcome(69),
                "codex-status": CommandOutcome(255, b"", b"connection timed out"),
            })
            outcome = engine.execute(task.task_id, executor)
            self.assertEqual(bool(executor.calls), polled, seconds)
            observations += polled
            self.assertEqual(engine.task(task.task_id).provider_start_errors, observations)
            self.assertNotIn("codex-cancel", self.purposes(executor))
            self.assertEqual(outcome.status, "cancelling" if seconds == 300 else "running")
        self.assertEqual(PROVIDER_START_UNREACHABLE_SECONDS, 300)
        # Failure still requires a successful fence, even after five minutes.
        failed_cancel = self.executor(**{"codex-cancel": CommandOutcome(255)})
        self.assertEqual(engine.reconcile_cancel(task.task_id, failed_cancel).status, "cancelling")
        self.reconcile_start_failure(engine, task)
        self.assertEqual(engine.task(task.task_id).status, "failed")

    def test_control_and_banner_timeouts_recover_after_old_retry_limit(self):
        for diagnostic in (b"control request timed out",
                           b"connection timed out during banner exchange"):
            with self.subTest(diagnostic=diagnostic):
                engine = self.engine()
                task = self.codex_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)
                moment = self.start_retry_clock(engine)
                initial = moment[0]
                for seconds in (0, 5, 15, 35, 75, 135):
                    moment[0] = initial + dt.timedelta(seconds=seconds)
                    executor = self.executor(**{
                        "codex-start": CommandOutcome(255, b"", diagnostic),
                        "codex-get": CommandOutcome(69),
                        "codex-status": CommandOutcome(0, b'{"state":"prepared"}'),
                    })
                    self.assertEqual(engine.execute(task.task_id, executor).status, "running")
                self.assertEqual(engine.task(task.task_id).provider_start_errors, 6)
                moment[0] = initial + dt.timedelta(seconds=195)
                executor = self.executor(**{
                    "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
                })
                self.assertEqual(engine.execute(task.task_id, executor).status, "running")
                self.assertTrue(engine.task(task.task_id).prompt_accepted)

    def test_start_held_by_the_host_pause_is_not_an_error_of_the_attempt(self):
        self.start_held_by_the_host_pause(accepted=True)

    def test_start_held_by_the_host_pause_ends_within_its_limit(self):
        self.start_held_by_the_host_pause(accepted=False)

    def start_held_by_the_host_pause(self, *, accepted):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        moment = self.start_retry_clock(engine)
        initial = moment[0]
        held = CommandOutcome(69, b"", b"shared host transport cooldown", transport_wait=True, process_started=False)

        def tick(seconds):
            moment[0] = initial + dt.timedelta(seconds=seconds)
            return engine.execute(task.task_id, self.executor(**{
                "codex-start": held, "codex-get": CommandOutcome(69),
                "codex-status": CommandOutcome(0, b'{"state":"prepared"}'),
            })).status

        for seconds in range(0, 901, 100):
            self.assertEqual(tick(seconds), "running", seconds)
        self.assertEqual(engine.task(task.task_id).provider_start_errors, 0)
        if not accepted:
            # The pause is bounded: the slot is not held for ever.
            self.assertEqual(tick(1900), "running")
            self.assertEqual(tick(2300), "cancelling")
            return
        moment[0] += dt.timedelta(seconds=5)
        executor = self.executor(**{"codex-status": CommandOutcome(0, self.running_bytes(engine, task))})
        self.assertEqual(engine.execute(task.task_id, executor).status, "running")
        self.assertTrue(engine.task(task.task_id).prompt_accepted)

    def test_refunded_attempt_gets_a_fresh_start_budget(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        moment = self.start_retry_clock(engine)
        def tick():
            return engine.execute(task.task_id, self.executor(**{
                "codex-start": CommandOutcome(255), "codex-get": CommandOutcome(69),
                "codex-status": CommandOutcome(255),
            }))
        self.assertEqual(tick().status, "running")
        with engine.ledger.transaction(True) as txn:
            txn.append("task_deferred", task.task_id, {
                "provider": "codex", "host": CODEX_MAC, "classification": "rate_limit",
                "detail": "provider cooldown", "evidence_sha256": "a" * 64,
                "cooldown_until": moment[0].isoformat(), "consecutive": 1,
                "attempt": 1, "lane": MAC_CODEX,
            }, "refunded-start")
        moment[0] += dt.timedelta(seconds=600)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self.assertEqual(engine.task(task.task_id).attempt, 1)
        self.assertEqual(tick().status, "running")
        moment[0] += dt.timedelta(seconds=5)
        self.assertEqual(tick().status, "running")
        self.assertEqual(engine.task(task.task_id).provider_start_errors, 2)

    def test_endpoint_deadline_outlives_the_local_tick_bound(self):
        now = dt.datetime(2026, 8, 13, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: now)
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        deadline = int(now.timestamp()) + 180
        for tick in range(1, MAX_PROVIDER_START_DEFERRALS + 3):
            outcome = engine.execute(
                task.task_id,
                self.executor(
                    **{
                        "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                        "codex-get": CommandOutcome(69, b"", b"not ready"),
                        "codex-status": CommandOutcome(
                            0,
                            json.dumps(
                                {
                                    "state": "starting",
                                    "start": {
                                        "task_id": task.task_id,
                                        "attempt": 1,
                                        "payload_sha256": hashlib.sha256(
                                            build_review_packet(
                                                engine.task(task.task_id).packet,
                                                engine.task(task.task_id).packet_sha256,
                                            )
                                        ).hexdigest(),
                                        "deadline_at": deadline,
                                    },
                                }
                            ).encode(),
                        ),
                    }
                ),
            )
            self.assertEqual(outcome.status, "running", tick)
        state = engine.task(task.task_id)
        self.assertEqual(state.status, "running")
        self.assertEqual(state.provider_start_deadline_at, deadline)

    def test_endpoint_cannot_slide_the_persisted_deadline(self):
        now = dt.datetime(2026, 8, 13, tzinfo=dt.timezone.utc)
        engine = self.engine(clock=lambda: now)
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def tick(deadline):
            return engine.execute(
                task.task_id,
                self.executor(
                    **{
                        "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                        "codex-get": CommandOutcome(69, b"", b"not ready"),
                        "codex-status": CommandOutcome(
                            0,
                            json.dumps(
                                {
                                    "state": "starting",
                                    "start": {
                                        "task_id": task.task_id,
                                        "attempt": 1,
                                        "payload_sha256": hashlib.sha256(
                                            build_review_packet(
                                                engine.task(task.task_id).packet,
                                                engine.task(task.task_id).packet_sha256,
                                            )
                                        ).hexdigest(),
                                        "deadline_at": deadline,
                                    },
                                }
                            ).encode(),
                        ),
                    }
                ),
            )

        first = int(now.timestamp()) + 180
        self.assertEqual(tick(first).status, "running")
        self.assertEqual(tick(first + 180).status, "running")
        state = engine.task(task.task_id)
        self.assertEqual(state.provider_start_deadline_at, first)
        self.assertEqual(
            state.provider_start_failures,
            2,
            "a sliding deadline is evidence, not a replacement for the immutable first one",
        )

    def test_the_bounded_failure_returns_the_lane_to_the_next_task(self):
        """The scheduler, not a hand-driven engine, has to let go of the lane."""
        engine = self.engine()
        moment = self.start_retry_clock(engine)
        stuck = self.codex_task(engine)
        ambiguous = lambda: self.executor(  # noqa: E731 - one expression, read in place
            **{
                "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, b'{"state":"absent"}'),
            }
        )
        scheduler = Scheduler(engine, ambiguous, lanes=[MAC_CODEX])
        for _ in range(MAX_PROVIDER_START_DEFERRALS):
            moment[0] += dt.timedelta(seconds=60)
            scheduler.tick()
        self.assertEqual(engine.task(stuck.task_id).status, "cancelling")
        cancelling = self.executor(
            **{
                "codex-cancel": CommandOutcome(
                    0, b'{"state":"done","provider":"absent"}'
                )
            }
        )
        Scheduler(engine, lambda: cancelling, lanes=[MAC_CODEX]).tick()
        self.assertEqual(engine.task(stuck.task_id).status, "failed")
        self.assertIsNone(engine.task(stuck.task_id).lease)

        # And the lane really is free: the next task claims it and runs.
        following = self.codex_task(engine)
        report = scheduler.tick()
        self.assertEqual(
            [outcome.task_id for outcome in report.outcomes], [following.task_id]
        )
        self.assertEqual(engine.task(following.task_id).status, "running")


class DurableStartFailureTests(ProStartLifecycleCase):
    """The endpoint says the start died. That is an answer, not a gap."""

    def test_detached_cpu_refusal_preserves_task_beyond_start_budget(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        failure = json.dumps({"state": "crashed", "start_failure": {
            "classification": "resources", "retryable": True,
            "reason": "Pro CPU busy: load1=72.00, threshold=16; waiting 75"}}).encode()
        for _ in range(MAX_PROVIDER_START_DEFERRALS + 3):
            result = engine.execute(task.task_id, self.executor(**{
                "codex-start": CommandOutcome(70, b'', b'start failed'),
                "codex-get": CommandOutcome(69, b'', b'not ready'),
                "codex-status": CommandOutcome(0, failure),
            }))
            self.assertEqual(result.status, 'running', repr(result))
            state = engine.task(task.task_id)
            self.assertIsNone(state.failure)
            self.assertEqual(state.summary()['execution_phase'], 'waiting_capacity')
            self.assertIn('load1=72.00', state.provider_start_detail)

    def crashed(self, *, retryable: bool, reason: str) -> bytes:
        return json.dumps(
            {
                "state": "crashed",
                "start_failure": {
                    "state": "start-failed",
                    "classification": "child-died-before-acceptance",
                    "retryable": retryable,
                    "reason": reason,
                },
            }
        ).encode()

    def test_disappeared_model_fails_once_with_packet_id(self):
        engine = self.engine()
        task = self.codex_task(engine, execution_profile="astra62-investigate-v1", scope=["src"])
        engine.claim(MAC_CODEX, task_id=task.task_id)
        failure = {"classification": "model-catalog", "retryable": False, "reason": "private-detail"}
        executor = self.executor(**{
            "codex-start": CommandOutcome(69, b"", b"private-detail"),
            "codex-get": CommandOutcome(69, b"", b"no persisted result"),
            "codex-status": CommandOutcome(0, json.dumps(
                {"state": "crashed", "start_failure": failure}).encode()),
        })
        self.assertEqual(engine.execute(task.task_id, executor).status, "cancelling")
        self.reconcile_start_failure(engine, task)
        reason = engine.task(task.task_id).failure["reason"]
        self.assertIn("gpt-6.2-astra", reason)
        self.assertNotIn("private-detail", reason)
        self.assertNotIn("unclassified", reason)
        self.assertNotIn("retries", reason)
        self.assertEqual(self.purposes(executor).count("codex-start"), 1)

    def test_a_terminal_start_failure_ends_the_attempt_immediately(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        acceptance_token = "fx-unaccepted"
        outcome = engine.execute(
            task.task_id,
            self.executor(
                **{
                    "codex-start": CommandOutcome(
                        70,
                        acceptance_token.encode(),
                        f"start failed {acceptance_token}".encode(),
                    ),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(
                        0,
                        self.crashed(
                            retryable=False,
                            reason=acceptance_token,
                        ),
                    ),
                }
            ),
        )
        self.assertEqual(outcome.status, "cancelling")
        stored = engine.load_result(task.task_id)
        durable = json.dumps(
            {
                "result": stored,
                "ledger": engine.ledger.read_verified(),
            },
            sort_keys=True,
        )
        self.assertNotIn(acceptance_token, durable)
        self.assertEqual(stored["artifacts"], [])
        self.assertEqual(
            stored["stdout"],
            "[ai-link] withheld unaccepted remote start transport; "
            "raw diagnostics remain on the endpoint\n",
        )
        self.assertEqual(stored["stderr"], "")
        self.reconcile_start_failure(engine, task)
        state = engine.task(task.task_id)
        self.assertIn("durably failed to start", state.failure["reason"])
        self.assertNotIn(acceptance_token, state.failure["reason"])
        self.assertEqual(state.provider_start_failures, 1)

    def test_a_retryable_start_failure_is_retried_within_the_same_bound(self):
        engine = self.engine()
        moment = self.start_retry_clock(engine)
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        acceptance_token = "fx-retryable"
        for tick in range(1, MAX_PROVIDER_START_DEFERRALS + 1):
            moment[0] += dt.timedelta(seconds=60)
            executor = self.executor(
                **{
                    "codex-start": CommandOutcome(
                        70,
                        acceptance_token.encode(),
                        f"worker busy {acceptance_token}".encode(),
                    ),
                    "codex-get": CommandOutcome(69, b"", b"no persisted result"),
                    "codex-status": CommandOutcome(
                        0,
                        self.crashed(
                            retryable=True,
                            reason=acceptance_token,
                        ),
                    ),
                }
            )
            outcome = engine.execute(task.task_id, executor)
            self.assertIn("codex-start", self.purposes(executor))
            if tick < MAX_PROVIDER_START_DEFERRALS:
                self.assertEqual(outcome.status, "running")
        self.assertEqual(engine.task(task.task_id).status, "cancelling")
        stored = engine.load_result(task.task_id)
        durable = json.dumps(
            {"result": stored, "ledger": engine.ledger.read_verified()},
            sort_keys=True,
        )
        self.assertNotIn(acceptance_token, durable)
        self.assertEqual(stored["artifacts"], [])
        self.reconcile_start_failure(engine, task)
        self.assertEqual(engine.task(task.task_id).status, "failed")


@unittest.skipUnless(
    sys.platform == "darwin" and os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "requires macOS host processes and PRO_WORKER_HOST_TESTS=1 outside sandbox",
)
class TerminalBusyEndpointWrapperTests(_CodexStartFixture):
    """Exercise rc=75 through the shipped shell dispatcher, without ssh/live state."""

    def test_actual_manifest_wrapper_preserves_the_exact_busy_triplet(self):
        self.directory.mkdir(parents=True)
        (self.directory / "identity").write_text(
            f"demo|{self.payload_sha}\n", encoding="utf-8"
        )
        (self.directory / "meta.json").write_text(
            json.dumps(
                {
                    "task_id": ENDPOINT_TASK_ID,
                    "attempt": int(ENDPOINT_ATTEMPT),
                    "payload_sha256": self.payload_sha,
                    "generation": 1,
                    "state": "done",
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        (self.directory / "final.txt").write_bytes(b"wrapper busy fixture\n")
        lock = self.directory / ".terminal.freeze.lock"
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            result = self._run(
                "manifest",
                "demo",
                ENDPOINT_TASK_ID,
                ENDPOINT_ATTEMPT,
                self.payload_sha,
                "1",
            )
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        self.assertEqual(result.returncode, TERMINAL_TRANSFER_BUSY_EXIT)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr,
            (TERMINAL_TRANSFER_BUSY_MESSAGE + "\n").encode("ascii"),
        )
        self.assertFalse((self.directory / "terminal-1").exists())


class ProviderAcceptanceTests(ProStartLifecycleCase):
    def test_cyber_policy_reason_reaches_central_result_and_owner_get(self):
        reason = (
            "Codex provider refused the request under its cybersecurity policy. "
            "Do not resubmit or rephrase the same request; it needs provider access approval."
        )
        for mode in ("review", "implement"):
            with self.subTest(mode=mode):
                engine = self.engine()
                task = self.codex_task(engine, mode=mode)
                engine.claim(MAC_CODEX, task_id=task.task_id)

                def handler(command):
                    if command.purpose == "codex-health":
                        return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                    if command.purpose == "codex-prepare":
                        return CommandOutcome(0, b'{"state":"created"}')
                    acceptance = self.acceptance(engine, task)
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, json.dumps(acceptance).encode())
                    if command.purpose not in CODEX_RESULT_PURPOSES:
                        return None
                    meta = {
                        "task_id": task.task_id, "project": acceptance["project"],
                        "attempt": 1, "payload_sha256": acceptance["payload_sha256"],
                        "acceptance_token": acceptance["acceptance_token"],
                        "acceptance": acceptance, "state": "failed",
                        "mode": acceptance["mode"], "exit_code": 1,
                    }
                    return terminal_reply(
                        command, meta=meta, final=reason,
                        patch="diff --git a/scoped.txt b/scoped.txt\n" if mode == "implement" else "",
                    )

                executor = FakeExecutor(handler=handler)
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "failed")
                self.assertEqual(outcome.exit_code, 1)
                self.assertIn(reason, outcome.detail)
                state = engine.task(task.task_id)
                self.assertIn(reason, state.failure["reason"])
                stored = engine.load_result(task.task_id)
                self.assertIn(reason, stored["final"])
                self.assertEqual(self.purposes(executor).count("codex-start"), 1)
                self.assertFalse(state.deferrals)
                if mode == "implement":
                    self.assertIn("preserved-work.patch", [item["path"] for item in stored["artifacts"]])
                output = io.StringIO()
                with patch.object(cli, "build_owner_client", return_value=object()), \
                     patch.object(cli, "_owner_json", return_value=stored), redirect_stdout(output):
                    self.assertEqual(cli.command_get(Namespace(task_id=task.task_id, attempt=None,
                                                               part=None, json=False)), 0)
                self.assertIn(reason, output.getvalue())

    """Only a receipt from the endpoint makes a task `working`."""

    def test_family_rescue_reopens_only_delivery_once_without_provider_start(self):
        from .test_inherited_delegation import load_controld
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(75, b"", b"terminal snapshot freeze is busy; retry transfer only\n")
            return None

        engine.execute(task.task_id, FakeExecutor(handler=handler))
        engine.reconcile_terminal_transfer(task.task_id, FakeExecutor(), retry_attempts=20)
        failed = engine.task(task.task_id)
        self.assertEqual(failed.status, "failed")
        broker = load_controld().ControlStore(self.root / "rescue.sqlite3")
        self.addCleanup(broker.close)
        for record in engine.ledger.read_verified():
            broker.append(event=record["event"], task_id=record["task_id"],
                          payload=record["payload"], idempotency_key=record["idempotency_key"],
                          peer_uid=0, role="unrestricted")
        request, claims = {"task_id": task.task_id}, {"task_id": task.task_id}
        # append() above imports into another ledger with fresh recorded_at.
        # Compare rescue against that broker's state, not the source timestamp.
        before_rescue = broker.agent_states()[task.task_id]
        with self.assertRaises(AiLinkError):
            broker.agent_family_rescue(request, {"task_id": "task-foreign"}, peer_uid=1000)
        response = broker.agent_family_rescue(request, claims, peer_uid=1000)
        self.assertEqual(response["task"]["status"], "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertEqual(broker.agent_family_rescue(request, claims, peer_uid=1000), response)
        restored = broker.agent_states()[task.task_id]
        self.assertEqual(restored.attempt, failed.attempt)
        self.assertEqual(restored.session, before_rescue.session)
        engine._append(task.task_id, "remote_terminal_transfer_pending", dict(failed.terminal_transfer), "transfer-rescue:1")
        executor = FakeExecutor(handler=handler)
        self.assertEqual(engine.reconcile_terminal_transfer(task.task_id, executor).status,
                         "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertEqual(self.purposes(executor), ["codex-get"])
        outcome = engine.reconcile_terminal_transfer(task.task_id, FakeExecutor(), retry_attempts=20)
        self.assertEqual(outcome.status, "failed")
        with self.assertRaises(AiLinkError):
            engine._append(task.task_id, "remote_terminal_transfer_pending", dict(failed.terminal_transfer), "another-rescue")

    def test_accepted_poll_uses_only_versioned_status_from_manifest(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        started = self.executor(**{
            "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
        })
        self.assertEqual(engine.execute(task.task_id, started).status, "running")

        for label, version, calls in (
            ("advertised", {"poll_protocol_version": 1}, ["codex-get"]),
            ("legacy", {}, ["codex-get", "codex-status"]),
            ("unknown", {"poll_protocol_version": 2}, ["codex-get", "codex-status"]),
        ):
            with self.subTest(endpoint=label):
                status = self.running_bytes(engine, task)
                frame = json.dumps({**json.loads(status), **version}).encode() if version else b""
                executor = self.executor(**{
                    "codex-get": CommandOutcome(69, frame),
                    "codex-status": CommandOutcome(0, status),
                })
                self.assertEqual(engine.execute(task.task_id, executor).status, "running")
                self.assertEqual(self.purposes(executor), calls)
                self.assertIn("manifest", executor.calls[0].argv)

    def test_versioned_running_status_rechecks_the_bound_provider(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self._start_accepted_implementation(engine, task)
        acceptance = self.acceptance(engine, task)
        acceptance["capability"]["lease_owner"] = "wrong-provider"
        frame = {"poll_protocol_version": 1, "state": "running", "acceptance": acceptance}
        executor = self.executor(**{"codex-get": CommandOutcome(69, json.dumps(frame).encode())})

        self.assertEqual(engine.execute(task.task_id, executor).status, "failed")
        self.assertNotIn("codex-start", self.purposes(executor))
        self.assertNotIn("codex-status", self.purposes(executor))
        self.assertIn("acceptance-proof-rejected", engine.load_result(task.task_id)["final"])

    def test_manifest_unreadable_after_done_parks_transfer(self):
        for exit_code in (69, 255, 0, 64):
            with self.subTest(exit_code=exit_code):
                engine = self.engine()
                task = self.codex_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)

                def handler(command):
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, self.accepted_bytes(engine, task))
                    if command.purpose == "codex-get":
                        self.assertEqual(command.argv[3], "manifest")
                        return CommandOutcome(exit_code, b"", b"write failed")
                    if command.purpose == "codex-status":
                        status = {"state": "done", "acceptance": self.acceptance(engine, task)}
                        return CommandOutcome(0, json.dumps(status).encode())
                    return None

                executor = FakeExecutor(handler=handler)
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
                self.assertEqual(self.purposes(executor).count("codex-start"), 1)
                self.assertEqual(self.purposes(executor).count("codex-get"), 2)
                exhausted = engine.reconcile_terminal_transfer(
                    task.task_id, FakeExecutor(), retry_attempts=20,
                )
                self.assertEqual(exhausted.status, "failed")

    def test_manifest_usage_error_parks_and_recovers_without_restarting(self):
        for after_status in (False, True):
            with self.subTest(after_status=after_status):
                engine = self.engine()
                task = self.codex_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)
                reads = 0

                def unavailable(command):
                    nonlocal reads
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, self.accepted_bytes(engine, task))
                    if command.purpose == "codex-status":
                        self.assertTrue(after_status)
                        status = {"state": "done", "acceptance": self.acceptance(engine, task)}
                        return CommandOutcome(0, json.dumps(status).encode())
                    if command.purpose == "codex-get":
                        self.assertEqual(command.argv[3], "manifest")
                        reads += 1
                        if after_status and reads == 1:
                            return CommandOutcome(69)
                        return CommandOutcome(
                            64, b"", b"ai-link-codex-task: usage: health | status|get|cancel|cleanup\n",
                        )
                    return None

                executor = FakeExecutor(handler=unavailable)
                self.assertEqual(engine.execute(task.task_id, executor).status,
                                 "REMOTE_TERMINAL_TRANSFER_PENDING")
                state = engine.task(task.task_id)
                self.assertIn("rejected the manifest verb with a usage error", state.terminal_transfer["detail"])
                self.assertIsNone(state.lease)
                self.assertFalse(state.results)
                self.assertEqual(self.purposes(executor).count("codex-start"), 1)
                self.assertNotIn("codex-cleanup", self.purposes(executor))

                retry = FakeExecutor(handler=unavailable)
                result = engine.reconcile_terminal_transfer(task.task_id, retry)
                self.assertEqual(result.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
                self.assertEqual(self.purposes(retry), ["codex-get"])

                def ready(command):
                    acceptance = self.acceptance(engine, task)
                    meta = {**acceptance, "state": "done", "exit_code": 0, "acceptance": acceptance}
                    return terminal_reply(command, meta=meta, final="Preserved result")

                recovery = FakeExecutor(handler=ready)
                self.assertEqual(engine.reconcile_terminal_transfer(task.task_id, recovery).status, "completed")
                self.assertEqual(self.purposes(recovery), ["codex-get", "codex-result-chunk", "codex-result-chunk"])
                self.assertEqual(engine.task(task.task_id).attempt, 1)
                self.assertEqual(engine.load_result(task.task_id)["final"], "Preserved result")

    def test_manifest_busy_parks_and_retries_transfer_only(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get" and "manifest" in command.argv:
                return CommandOutcome(
                    TERMINAL_TRANSFER_BUSY_EXIT,
                    b"",
                    b"terminal snapshot freeze is busy; retry transfer only\n",
                )
            if command.purpose in {"codex-get", "codex-status"}:
                raise AssertionError(
                    "retryable manifest contention reached status"
                )
            return None

        first = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, first)
        self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        state = engine.task(task.task_id)
        self.assertEqual(state.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertIsNone(state.lease)
        self.assertEqual(self.purposes(first).count("codex-start"), 1)
        self.assertEqual(self.purposes(first).count("codex-get"), 1)
        self.assertNotIn("codex-status", self.purposes(first))

        retry = FakeExecutor(handler=handler)
        report = Scheduler(
            engine,
            lambda: retry,
            lanes=[MAC_CODEX],
            terminal_transfer_retry_base=1,
            terminal_transfer_retry_max=2,
        ).tick()
        self.assertFalse(report.errors)
        self.assertEqual(report.outcomes[0].status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertEqual(self.purposes(retry), ["codex-get"])
        self.assertEqual(
            engine.task(task.task_id).status,
            "REMOTE_TERMINAL_TRANSFER_PENDING",
        )
        parked = [
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
        ]
        self.assertEqual(len(parked), 1)
        self.assertEqual(
            parked[-1]["detail"],
            "frozen terminal manifest is busy; retry transfer only",
        )
        def ready(command):
            acceptance = self.acceptance(engine, task)
            meta = {**acceptance, "state": "done", "exit_code": 0, "acceptance": acceptance}
            return terminal_reply(command, meta=meta, final="Recovered answer")
        recovered = FakeExecutor(handler=ready)
        self.assertEqual(engine.reconcile_terminal_transfer(task.task_id, recovered).status, "completed")
        self.assertEqual(self.purposes(recovered), ["codex-get", "codex-result-chunk", "codex-result-chunk"])
        self.assertEqual(engine.load_result(task.task_id)["final"], "Recovered answer")
        self.assertNotIn(task.task_id, engine._execution_tokens)

    def test_parked_transfer_is_never_claimed_reaped_requeued_or_relaunched(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._park_terminal_transfer(task, b"fixture", 75, "fixture park")

        self.assertIsNone(engine.claim(MAC_CODEX, task_id=task.task_id))
        self.assertIsNone(engine.claim(MAC_CODEX))
        self.assertEqual(engine.reap(), [])
        with self.assertRaisesRegex(UsageError, "only a failed task"):
            engine.retry(task.task_id, "must not relaunch accepted provider")
        self.assertNotIn(
            "REMOTE_TERMINAL_TRANSFER_PENDING",
            EVENT_SPECS["lease_expired"].sources,
        )
        self.assertNotIn(
            "REMOTE_TERMINAL_TRANSFER_PENDING",
            EVENT_SPECS["task_requeued"].sources,
        )
        state = engine.task(task.task_id)
        self.assertEqual(state.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertIsNone(state.lease)
        self.assertEqual(state.attempt, 1)

    def test_scan_claim_skips_a_parked_head_and_claims_the_queued_task_behind(self):
        engine = self.engine()
        parked = self.codex_task(engine, prompt="first parked transfer")
        engine.claim(MAC_CODEX, task_id=parked.task_id)
        engine._park_terminal_transfer(parked, b"fixture", 75, "fixture park")
        queued = self.codex_task(engine, prompt="queued behind parked transfer")

        claimed = engine.claim(MAC_CODEX)

        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.task_id, queued.task_id)
        self.assertEqual(claimed.status, "claimed")
        self.assertEqual(
            engine.task(parked.task_id).status,
            "REMOTE_TERMINAL_TRANSFER_PENDING",
        )
        self.assertIsNone(engine.task(parked.task_id).lease)

    def test_bare_exit_75_without_the_exact_wrapper_frame_is_not_trusted(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        transport_secret = "fx-bare-exit-75"

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get" and "manifest" in command.argv:
                return CommandOutcome(
                    TERMINAL_TRANSFER_BUSY_EXIT,
                    transport_secret.encode(),
                    f"foreign wrapper failure {transport_secret}\n".encode(),
                )
            if command.purpose in {"codex-get", "codex-status"}:
                raise AssertionError("unverified exit 75 escaped transfer-only parking")
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        parked = [
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
        ]
        self.assertEqual(
            parked[-1]["detail"],
            "unverified terminal transfer disposition; retry transfer only",
        )
        self.assertNotIn(
            transport_secret,
            json.dumps(engine.ledger.read_verified(), sort_keys=True),
        )
        self.assertEqual(
            self.purposes(executor),
            ["codex-health", "codex-start", "codex-get"],
        )

    def test_malformed_manifest_withholds_every_pre_identity_transport_byte(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        manifest_secret = "fx-bad-manifest"
        status_secret = "fx-bad-status"
        malformed = json.dumps(
            {"schema_version": 1, "transport_secret": manifest_secret},
            separators=(",", ":"),
        ).encode() + b"\n"

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get" and "manifest" in command.argv:
                return CommandOutcome(0, malformed, manifest_secret.encode())
            if command.purpose == "codex-status":
                return CommandOutcome(70, status_secret.encode(), status_secret.encode())
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        parked = [
            record["payload"]
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
        ]
        self.assertEqual(len(parked), 1)
        self.assertEqual(
            parked[0]["detail"],
            "terminal result transfer failed before identity verification",
        )
        durable = json.dumps(engine.ledger.read_verified(), sort_keys=True)
        self.assertNotIn(manifest_secret, durable)
        self.assertNotIn(status_secret, durable)
        self.assertNotIn("schema is malformed", durable)
        self.assertEqual(
            set(parked[0]),
            {"attempt", "lane", "receipt_sha256", "detail"},
        )

    def test_malformed_pre_identity_status_stays_parked_not_terminal(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        manifest_secret = "fx-raw-manifest"
        status_secret = "fx-raw-status"

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get" and "manifest" in command.argv:
                return CommandOutcome(0, b'{"schema_version":', manifest_secret.encode())
            if command.purpose == "codex-status":
                return CommandOutcome(0, b"[]", status_secret.encode())
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertEqual(engine.task(task.task_id).status, outcome.status)
        self.assertIsNone(engine.task(task.task_id).failure)
        self.assertEqual(
            self.purposes(executor),
            ["codex-health", "codex-start", "codex-get", "codex-status"],
        )
        durable = json.dumps(engine.ledger.read_verified(), sort_keys=True)
        self.assertNotIn(manifest_secret, durable)
        self.assertNotIn(status_secret, durable)
        self.assertIn("retry transfer only", durable)

    def test_transfer_parser_and_assembler_preserve_conflict_error(self):
        for boundary in ("parser", "assembler"):
            with self.subTest(boundary=boundary):
                engine = self.engine()
                task = self.codex_task(engine, dedupe_key=f"conflict-{boundary}")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                conflict = f"{boundary} control CAS conflict"
                meta = b"{}"
                manifest = json.dumps(
                    {
                        "schema_version": 1,
                        "task_id": task.task_id,
                        "attempt": 1,
                        "generation": 1,
                        "packet_sha256": self.acceptance(engine, task)["payload_sha256"],
                        "remote_state": "done",
                        "files": [
                            {
                                "name": "meta",
                                "bytes": len(meta),
                                "sha256": hashlib.sha256(meta).hexdigest(),
                            }
                        ],
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode() + b"\n"

                def handler(command):
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, self.accepted_bytes(engine, task))
                    if command.purpose == "codex-get" and "manifest" in command.argv:
                        return CommandOutcome(0, manifest)
                    return None

                target = (
                    "fleet_marshal.engine.TerminalManifest.parse"
                    if boundary == "parser"
                    else "fleet_marshal.engine.assemble_file"
                )
                executor = FakeExecutor(handler=handler)
                with patch(target, side_effect=ConflictError(conflict)):
                    with self.assertRaisesRegex(ConflictError, conflict):
                        engine.execute(task.task_id, executor)
                self.assertFalse(any(
                    record["event"] == "remote_terminal_transfer_pending"
                    for record in engine.ledger.read_verified()
                    if record["task_id"] == task.task_id
                ))

    def test_reconciliation_outer_guard_preserves_conflict_error(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._park_terminal_transfer(task, b"fixture", 70, "fixture park")
        conflict = "reconcile control CAS conflict"
        with patch.object(
            engine, "_recorded_memory", side_effect=ConflictError(conflict)
        ):
            with self.assertRaisesRegex(ConflictError, conflict):
                engine.reconcile_terminal_transfer(task.task_id, FakeExecutor())
        parked = [
            record
            for record in engine.ledger.read_verified()
            if record["event"] == "remote_terminal_transfer_pending"
            and record["task_id"] == task.task_id
        ]
        self.assertEqual(len(parked), 1)

    def test_accepted_provider_survives_early_invalid_result_then_lands_clean_result(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        polls = 0

        def handler(command):
            nonlocal polls
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose == "codex-status":
                return CommandOutcome(0, self.running_bytes(engine, task))
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            if command.purpose == "codex-get":
                polls += 1
                if polls == 1:
                    return CommandOutcome(0, b'{"schema_version":')
            return terminal_reply(
                command,
                meta={
                    "task_id": task.task_id,
                    "attempt": 1,
                    "payload_sha256": acceptance["payload_sha256"],
                    "acceptance_token": acceptance["acceptance_token"],
                    "state": "done",
                    "exit_code": 0,
                },
                final="clean descendant result",
            )

        first = FakeExecutor(handler=handler)
        self.assertEqual(engine.execute(task.task_id, first).status, "running")
        self.assertEqual(engine.task(task.task_id).status, "running")
        self.assertEqual(self.purposes(first).count("codex-start"), 1)
        self.assertIn("codex-status", self.purposes(first))
        second = FakeExecutor(handler=handler)
        self.assertEqual(engine.execute(task.task_id, second).status, "completed")
        self.assertNotIn("codex-start", self.purposes(second))
        self.assertEqual(engine.task(task.task_id).result["report_sha256"], hashlib.sha256(
            b"clean descendant result"
        ).hexdigest())

    def test_exact_finalizing_provider_survives_an_incomplete_result(self):
        """Finalizing is live only when the same acceptance fence replays."""
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose == "codex-get":
                return CommandOutcome(0, b'{"schema_version":')
            if command.purpose == "codex-status":
                return CommandOutcome(
                    0,
                    json.dumps(
                        {"state": "finalizing", "acceptance": acceptance}
                    ).encode(),
                )
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "running")
        self.assertEqual(engine.task(task.task_id).status, "running")
        self.assertTrue(engine.task(task.task_id).prompt_accepted)
        self.assertEqual(self.purposes(executor).count("codex-start"), 1)
        self.assertIn("codex-status", self.purposes(executor))

    def test_invalid_terminal_result_with_unprovable_liveness_fails_once(self):
        """A bad completed result needs proof, not an endlessly renewed lease."""
        cases = {
            "status-exit": lambda acceptance: CommandOutcome(255, b"", b"status unavailable"),
            "unreadable-status": lambda acceptance: CommandOutcome(0, b"{", b""),
            "unknown-status": lambda acceptance: CommandOutcome(
                0, json.dumps({"state": "mystery", "acceptance": acceptance}).encode()
            ),
            "needs-finalize-is-not-liveness": lambda acceptance: CommandOutcome(
                0,
                json.dumps(
                    {"state": "needs_finalize", "acceptance": acceptance}
                ).encode(),
            ),
            "different-accepted-provider": lambda acceptance: CommandOutcome(
                0,
                json.dumps(
                    {
                        "state": "running",
                        "acceptance": {
                            **acceptance,
                            "capability": {
                                **acceptance["capability"],
                                "lease_id": "different-accepted-provider",
                            },
                        },
                    }
                ).encode(),
            ),
            "different-finalizing-provider": lambda acceptance: CommandOutcome(
                0,
                json.dumps(
                    {
                        "state": "finalizing",
                        "acceptance": {
                            **acceptance,
                            "capability": {
                                **acceptance["capability"],
                                "lease_owner": "different-finalizing-provider",
                            },
                        },
                    }
                ).encode(),
            ),
        }
        for name, status in cases.items():
            with self.subTest(name=name):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)

                def handler(command):
                    acceptance = self.acceptance(engine, task)
                    if command.purpose == "codex-health":
                        return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                    if command.purpose == "codex-prepare":
                        return CommandOutcome(0, b'{"state":"created"}')
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, json.dumps(acceptance).encode())
                    if command.purpose == "codex-status":
                        return status(acceptance)
                    if command.purpose in CODEX_RESULT_PURPOSES:
                        state = engine.task(task.task_id)
                        return terminal_reply(
                            command,
                            meta={
                                "task_id": task.task_id,
                                "project": acceptance["project"],
                                "attempt": 1,
                                "payload_sha256": acceptance["payload_sha256"],
                                "acceptance_token": acceptance["acceptance_token"],
                                "acceptance": acceptance,
                                "state": "done",
                                "mode": "write",
                                "exit_code": 0,
                            },
                            final="bad protocol result",
                            patch="diff --git a/a b/a\n",
                            agent_result=json.dumps(
                                {
                                    "task_id": task.task_id,
                                    "packet_sha256": state.packet_sha256,
                                }
                            ),
                        )
                    return None

                executor = FakeExecutor(handler=handler)
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "failed")
                self.assertEqual(engine.task(task.task_id).status, "failed")
                self.assertEqual(engine.load_result(task.task_id)["exit_code"], 70)
                artifact_paths = {
                    item["path"]
                    for item in engine.load_result(task.task_id)["artifacts"]
                }
                if name in {
                    "unreadable-status",
                    "different-accepted-provider",
                    "different-finalizing-provider",
                }:
                    self.assertEqual(artifact_paths, set())
                else:
                    self.assertIn("result.json", artifact_paths)
                self.assertEqual(self.purposes(executor).count("codex-start"), 1)

    def _start_accepted_implementation(self, engine, task) -> None:
        def first_handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(69, b"", b"not ready")
            if command.purpose == "codex-status":
                return CommandOutcome(0, self.running_bytes(engine, task))
            return None

        first = FakeExecutor(handler=first_handler)
        self.assertEqual(engine.execute(task.task_id, first).status, "running")

    def _invalid_protocol_executor(self, engine, task) -> FakeExecutor:
        def handler(command):
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-status":
                return CommandOutcome(0, self.running_bytes(engine, task))
            if command.purpose in CODEX_RESULT_PURPOSES:
                state = engine.task(task.task_id)
                return terminal_reply(
                    command,
                    meta={
                        "task_id": task.task_id,
                        "project": acceptance["project"],
                        "attempt": 1,
                        "payload_sha256": acceptance["payload_sha256"],
                        "acceptance_token": acceptance["acceptance_token"],
                        "acceptance": acceptance,
                        "state": "done",
                        "mode": "write",
                        "exit_code": 0,
                    },
                    final="bad protocol result",
                    patch="diff --git a/a b/a\n",
                    agent_result=json.dumps(
                        {
                            "task_id": task.task_id,
                            "packet_sha256": state.packet_sha256,
                        }
                    ),
                )
            return None

        return FakeExecutor(handler=handler)

    def _assert_shape_skew_is_durable(self, engine, task, executor) -> None:
        self.assertEqual(engine.task(task.task_id).status, "failed")
        stored = engine.load_result(task.task_id)
        self.assertEqual(stored["exit_code"], 70)
        self.assertIn("invalid status evidence", stored["final"])
        self.assertLessEqual(len(stored["final"]), 160)
        self.assertEqual(self.purposes(executor).count("codex-start"), 0)

    def test_acceptance_shape_skew_falls_through_to_a_durable_failure(self):
        """A rolling verifier shape error cannot escape the execution loop."""
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self._start_accepted_implementation(engine, task)
        executor = self._invalid_protocol_executor(engine, task)
        acceptance_token = "fx-accept"
        endpoint_token = self.acceptance(engine, task)["acceptance_token"]
        with patch.object(
            CodexProAdapter,
            "verify_acceptance_document",
            side_effect=AiLinkError(
                f"verifier accidentally exposed {acceptance_token}"
            ),
        ):
            outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        self._assert_shape_skew_is_durable(engine, task, executor)
        stored = engine.load_result(task.task_id)
        self.assertEqual(
            stored["final"],
            "the accepted Codex endpoint returned invalid status evidence: "
            "acceptance-proof-rejected (protocol)",
        )
        self.assertNotIn(acceptance_token, json.dumps(stored, sort_keys=True))
        self.assertNotIn(endpoint_token, json.dumps(stored, sort_keys=True))
        recorded = engine.task(task.task_id).latest_result()
        self.assertIsNotNone(recorded)
        self.assertEqual(recorded["artifacts"], [])
        for artifact in recorded["artifacts"]:
            data = engine.results.load_artifact_from_cas(
                task.task_id, recorded, artifact["path"]
            )
            self.assertNotIn(acceptance_token.encode(), data)

    def test_acceptance_cas_conflict_is_not_relabelled_as_provider_proof(self):
        """The caller preserves the internal conflict after its bounded retries."""
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        token = self.acceptance(engine, task)["acceptance_token"]
        executor = self.executor(
            **{
                "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            }
        )
        conflict = "stale control snapshot: third acceptance CAS conflict"
        with patch.object(
            engine,
            "_record_provider_acceptance",
            side_effect=ConflictError(conflict),
        ):
            with self.assertRaisesRegex(ConflictError, conflict):
                engine.execute(task.task_id, executor)

        current = engine.task(task.task_id)
        self.assertEqual(current.status, "running")
        self.assertEqual(current.provider_start_failures, 0)
        self.assertFalse(current.prompt_accepted)
        self.assertFalse(any(
            record["event"] == "provider_start_deferred"
            for record in engine.ledger.read_verified()
            if record["task_id"] == task.task_id
        ))
        self.assertEqual(current.results, {})
        self.assertIsNone(current.failure)
        bound_session = dict(current.session)
        resumed = self.executor(**{
            "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
        })
        report = Scheduler(engine, lambda: resumed, lanes=[MAC_CODEX]).tick()
        self.assertFalse(report.errors)
        current = engine.task(task.task_id)
        self.assertEqual(current.attempt, 1)
        self.assertEqual(current.session, bound_session)
        self.assertTrue(current.prompt_accepted)
        first_start = next(c for c in executor.calls if c.purpose == "codex-start")
        replay_start = next(c for c in resumed.calls if c.purpose == "codex-start")
        self.assertEqual(first_start.argv, replay_start.argv)
        self.assertEqual(first_start.stdin, replay_start.stdin)

    def test_status_shape_skew_falls_through_to_a_durable_failure(self):
        """A version-skew status object cannot escape or preserve false liveness."""
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self._start_accepted_implementation(engine, task)
        executor = self._invalid_protocol_executor(engine, task)
        with patch.object(CodexProAdapter, "parse_endpoint_json", return_value=[]):
            outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        self._assert_shape_skew_is_durable(engine, task, executor)

    def test_accepted_poll_with_malformed_status_fails_durably(self):
        """The ordinary no-manifest poll also contains status shape failures."""
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self._start_accepted_implementation(engine, task)
        executor = self.executor(
            **{
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, b"[]"),
            }
        )
        with patch.object(CodexProAdapter, "parse_endpoint_json", return_value=[]):
            outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        stored = engine.load_result(task.task_id)
        self.assertEqual(stored["exit_code"], 70)
        self.assertIn("malformed-status (attribute)", stored["final"])
        self.assertNotIn("codex-start", self.purposes(executor))

    def test_existing_finalizing_poll_rejects_a_different_provider(self):
        """Finalizing status replays the original acceptance, not just its word."""
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        self._start_accepted_implementation(engine, task)
        acceptance = self.acceptance(engine, task)
        acceptance["capability"]["lease_owner"] = "different-finalizing-provider"
        executor = self.executor(
            **{
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(
                    0,
                    json.dumps(
                        {"state": "finalizing", "acceptance": acceptance}
                    ).encode(),
                ),
            }
        )
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        stored = engine.load_result(task.task_id)
        self.assertEqual(stored["exit_code"], 70)
        self.assertIn("acceptance-proof-rejected (protocol)", stored["final"])
        self.assertEqual(
            stored["stdout"],
            "[ai-link] rejected invalid accepted-provider status binding; "
            "raw transport logs remain on the endpoint\n",
        )
        self.assertNotIn("codex-start", self.purposes(executor))

    def test_oversized_new_manifest_is_an_explicit_terminal_failure(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        transport_secret = "fx-big-manifest"
        oversized = json.dumps(
            {
                "schema_version": 1,
                "acceptance_token": transport_secret,
                "padding": "x" * MAX_MANIFEST_BYTES,
            },
            separators=(",", ":"),
        ).encode() + b"\n"

        def handler(command):
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose == "codex-get":
                return CommandOutcome(0, oversized)
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        self.assertEqual(engine.load_result(task.task_id)["exit_code"], 70)
        self.assertIn("oversized terminal manifest", engine.load_result(task.task_id)["final"])
        self.assertNotIn(
            transport_secret,
            json.dumps(engine.load_result(task.task_id), sort_keys=True),
        )
        self.assertNotEqual(engine.task(task.task_id).status, "REMOTE_TERMINAL_TRANSFER_PENDING")
        self.assertEqual(self.purposes(executor).count("codex-start"), 1)

    def test_large_final_is_transferred_and_then_cleaned_up(self):
        engine = self.engine()
        from .test_results import FakeCas
        engine.results.blob_client = FakeCas()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        large_final = "x" * (128 * 1024 + 1)

        def handler(command):
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            return terminal_reply(
                command,
                meta={
                    "task_id": task.task_id,
                    "attempt": 1,
                    "payload_sha256": acceptance["payload_sha256"],
                    "acceptance_token": acceptance["acceptance_token"],
                    "state": "done",
                    "exit_code": 0,
                },
                final=large_final,
            )

        outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(engine.load_result(task.task_id)["final"], large_final)
        # Exercise projection and cleanup for a task completed on the macOS lane.
        # The exact completed result is already durable.
        branch = f"ai-link/{task.task_id.removeprefix('task-')}/attempt-1"
        cleanup_executor = FakeExecutor(responses={
            "codex-cleanup": CommandOutcome(0, json.dumps({
                "state": "cleaned", "identity_retained": True, "branch_kept": branch,
            }).encode()),
        })
        cleanup = engine.reconcile_terminal_cleanup(task.task_id, cleanup_executor)
        self.assertEqual(self.purposes(cleanup_executor), ['codex-cleanup'])
        self.assertEqual(cleanup.exit_code, 0, engine.task(task.task_id).terminal_cleanup)
        self.assertEqual(engine.task(task.task_id).terminal_cleanup["state"], "completed")

    def test_verified_result_persists_no_raw_transport_or_acceptance_material(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        patch = "diff --git a/scoped.txt b/scoped.txt\n"
        final = "The verified scoped change is committed."
        acceptance_token = "a1" * 32
        sentinels = {
            "meta_value": "META-TRANSPORT-SENTINEL",
            "stdout": "REMOTE-STDOUT-SENTINEL",
            "stderr": "REMOTE-STDERR-SENTINEL",
            "finalizer_stdout": "FINALIZER-STDOUT-SENTINEL",
            "finalizer_stderr": "FINALIZER-STDERR-SENTINEL",
        }
        agent_result_bytes: list[bytes] = []

        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            acceptance = self.acceptance(engine, task)
            acceptance["acceptance_token"] = acceptance_token
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            state = engine.task(task.task_id)
            commit = "d" * 40
            result = {
                "schema_version": 2,
                "task_id": task.task_id,
                "packet_sha256": state.packet_sha256,
                "generation": 1,
                "status": "completed",
                "commit": commit,
                "branch": state.packet["branch"],
                "diff_sha256": hashlib.sha256(patch.encode()).hexdigest(),
                "report": final,
                "questions": [],
                "worker_receipts": [],
                "exit_code": 0,
            }
            meta = {
                "task_id": task.task_id,
                "project": acceptance["project"],
                "attempt": 1,
                "payload_sha256": acceptance["payload_sha256"],
                "acceptance_token": acceptance_token,
                "acceptance": acceptance,
                "transport_sentinel": sentinels["meta_value"],
                "state": "done",
                "mode": "write",
                "exit_code": 0,
                "base": state.packet["base_sha"],
                "base_is_ancestor": True,
                "worktree_dirty": False,
                "commit": commit,
                "branch": state.packet["branch"],
                "branch_matches": True,
                "commit_count": 1,
                "single_non_merge_commit": True,
                "exact_base_parent": True,
                "scope_ok": True,
                "scope_violations": [],
                "changed_path_count": 1,
                "changed_paths_complete": True,
                "changed_paths": ["scoped.txt"],
                "committed_generated_paths": [],
                "recovery_patch_complete": True,
                "finalizer_preserved_patch": True,
                "diff_sha256": hashlib.sha256(patch.encode()).hexdigest(),
            }
            agent_result = json.dumps(result, sort_keys=True, separators=(",", ":"))
            if command.purpose == "codex-get":
                agent_result_bytes.append(agent_result.encode())
            return terminal_reply(
                command, meta=meta, final=final, patch=patch, agent_result=agent_result,
                transport_stderr="\n".join(sentinels.values()).encode(),
            )

        outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
        self.assertEqual(outcome.status, "completed")
        stored = engine.load_result(task.task_id)
        marker = (
            "[ai-link] verified remote Codex result; "
            "raw transport logs remain on the endpoint\n"
        )
        self.assertEqual(stored["stdout"], marker)
        self.assertEqual(stored["stderr"], "")
        self.assertEqual(stored["final"], final)
        persisted = json.dumps(stored, sort_keys=True)
        self.assertNotIn(acceptance_token, persisted)
        self.assertNotIn("$ ", stored["stdout"])
        for sentinel in sentinels.values():
            self.assertNotIn(sentinel, persisted)
        artifacts = {item["path"]: item for item in stored["artifacts"]}
        self.assertEqual(
            artifacts["result.patch"]["sha256"],
            hashlib.sha256(patch.encode()).hexdigest(),
        )
        self.assertEqual(
            artifacts["result.json"]["sha256"],
            hashlib.sha256(agent_result_bytes[0]).hexdigest(),
        )

    def test_invalid_acceptance_reconciliation_sanitizes_durable_diagnostics(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        acceptance_token = "b2" * 32
        raw_sentinel = "INVALID-ACCEPTANCE-RAW-SENTINEL"

        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "codex-start":
                return CommandOutcome(
                    0,
                    json.dumps(
                        {"state": "starting", "raw_sentinel": raw_sentinel}
                    ).encode(),
                )
            acceptance = self.acceptance(engine, task)
            acceptance["acceptance_token"] = acceptance_token
            acceptance["capability"]["lease_id"] = "wrong-lease"
            acceptance["raw_sentinel"] = raw_sentinel
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            meta = {
                "task_id": task.task_id,
                "project": acceptance["project"],
                "attempt": 1,
                "payload_sha256": acceptance["payload_sha256"],
                "acceptance_token": acceptance_token,
                "acceptance": acceptance,
                "state": "failed",
                "mode": "write",
                "exit_code": 70,
            }
            return terminal_reply(
                command, meta=meta, final=raw_sentinel, transport_stderr=raw_sentinel.encode(),
            )

        outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
        self.assertEqual(outcome.status, "cancelling")
        self.assertNotEqual(engine.task(task.task_id).status, "completed")
        stored = engine.load_result(task.task_id)
        self.assertEqual(
            stored["stdout"],
            "[ai-link] withheld unaccepted remote start transport; "
            "raw diagnostics remain on the endpoint\n",
        )
        self.assertEqual(stored["stderr"], "")
        persisted = json.dumps(stored, sort_keys=True)
        self.assertNotIn(acceptance_token, persisted)
        self.assertNotIn(raw_sentinel, persisted)
        self.assertNotIn("$ ", stored["stdout"])
        self.assertIn("no exact acceptance binding", stored["final"])

    def test_an_acceptance_receipt_is_what_turns_starting_into_working(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        first = self.executor(
            **{
                "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            }
        )
        self.assertEqual(engine.execute(task.task_id, first).status, "running")
        state = engine.task(task.task_id)
        self.assertTrue(state.prompt_accepted)
        self.assertEqual(state.summary()["execution_phase"], "working")
        self.assertEqual(state.provider_start_failures, 0)

        second = self.executor(
            **{
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            }
        )
        engine.execute(task.task_id, second)
        purposes = self.purposes(second)
        self.assertNotIn("codex-start", purposes, "an accepted attempt is never restarted")
        self.assertNotIn("codex-health", purposes)

    def test_malformed_start_acceptance_is_bounded_not_raised(self):
        """Malformed start evidence follows the attributable start-failure path."""
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(
            **{
                "codex-start": CommandOutcome(0, b"[]"),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, b'{"state":"absent"}'),
            }
        )
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "running")
        state = engine.task(task.task_id)
        self.assertFalse(state.prompt_accepted)
        self.assertEqual(state.provider_start_failures, 1)
        self.assertIn("malformed Codex start evidence", outcome.detail)

    def test_implement_envelope_requires_the_current_attempt_branch(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        state = engine.task(task.task_id)
        envelope = build_envelope(
            state.packet,
            MemoryResult(policy="clean", status="disabled", provider="none", reason="test"),
            state.packet_sha256,
        ).decode()
        self.assertIn("logical task branch:", envelope)
        self.assertIn("Stay on the current checked-out branch", envelope)
        self.assertIn('"branch":"CURRENT_ATTEMPT_BRANCH"', envelope)
        self.assertNotIn("make exactly one non-merge git commit on the named task branch", envelope)

    def test_structured_codex_question_is_not_misreported_as_a_bad_commit(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command, *, failure_exit=None, final=""):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            state = engine.task(task.task_id)
            result = {
                "schema_version": 2,
                "task_id": task.task_id,
                "packet_sha256": state.packet_sha256,
                "generation": 1,
                "status": "question",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "The endpoint branch instruction conflicts with the checkout.",
                "questions": [
                    {
                        "kind": "clarification",
                        "text": "Should I remain on the current attempt branch?",
                    }
                ],
                "worker_receipts": [],
                "exit_code": 0,
            }
            meta = {
                "task_id": task.task_id,
                "project": acceptance["project"],
                "attempt": 1,
                "payload_sha256": acceptance["payload_sha256"],
                "acceptance_token": acceptance["acceptance_token"],
                "acceptance": acceptance,
                "state": "waiting",
                "mode": acceptance["mode"],
                "exit_code": 0,
            }
            if failure_exit is not None:
                meta.update(state="failed", exit_code=failure_exit)
            return terminal_reply(
                command, meta=meta, final=final,
                agent_result=json.dumps(result, sort_keys=True, separators=(",", ":")),
            )

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "waiting")
        current = engine.task(task.task_id)
        self.assertEqual(current.status, "waiting")
        self.assertIsNone(current.failure)
        self.assertEqual(len(current.open_questions()), 1)
        stored = engine.load_result(task.task_id)
        self.assertIn("current attempt branch", stored["final"])
        self.assertIn("result.json", [item["path"] for item in stored["artifacts"]])

        # The same protocol file left behind by a crashed executor is not a
        # fresh question. The endpoint failure must win over its exit_code=0.
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        def crashed(command):
            if command.purpose == "codex-get":
                engine._append(task.task_id, "task_live_updated", {
                    "attempt": 1, "thread_id": "thread-1", "turn_id": "turn-1",
                    "phase": "waiting", "activity": "question", "deliveries": {},
                }, "crash-live-question")
                engine._append(task.task_id, "question_raised", {
                    "question_id": "q-" + "c" * 16, "text": "Continue?",
                    "kind": "clarification", "asked_by": "codex",
                }, "crash-question")
                engine.answer(task.task_id, "q-" + "c" * 16, "Ответ перед потерей ACK")
                engine._append(task.task_id, "task_input_recorded", {
                    "request_id": "areq-" + "e" * 32, "author": "owner",
                    "attempt": 1, "text": "Последние замеры\n42 мс",
                }, "crash-input")
            return handler(command, failure_exit=1, final="Сохранённый отчёт исполнителя")
        outcome = engine.execute(task.task_id, FakeExecutor(handler=crashed))
        self.assertEqual(outcome.status, "failed")
        self.assertEqual(engine.task(task.task_id).open_questions(), [])
        result = engine.load_result(task.task_id)
        self.assertIn("coordinator-messages.json", [a["path"] for a in result["artifacts"]])
        self.assertEqual((Path(result["directory"]) / "artifacts/executor-final.txt").read_text(),
                         "Сохранённый отчёт исполнителя")
        recovered = (Path(result["directory"]) / "artifacts/coordinator-messages.json").read_bytes()
        self.assertEqual(json.loads(recovered)["messages"][0]["text"], "Последние замеры\n42 мс")
        self.assertEqual(json.loads(recovered)["answers"][0]["answer"], "Ответ перед потерей ACK")
        self.assertEqual(json.loads(recovered)["answers"][0]["delivery"], "saved")

        for endpoint_exit in (0, 1):
            with self.subTest(readonly_failed_exit=endpoint_exit):
                engine = self.engine()
                task = self.codex_task(engine, mode="review")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                def readonly_failed(command):
                    return handler(command, failure_exit=endpoint_exit, final="Partial review")
                outcome = engine.execute(task.task_id, FakeExecutor(handler=readonly_failed))
                self.assertEqual(outcome.status, "failed")
                result = engine.load_result(task.task_id)
                self.assertEqual((Path(result["directory"]) / "artifacts/executor-final.txt").read_text(), "Partial review")

    def test_verified_write_overrides_stale_protocol_but_not_failed_evidence(self):
        cases = [(status, None) for status in ("question", "failed", "completed")]
        cases += [("completed", flaw) for flaw in ("scope_ok", "worktree_dirty", "diff_sha256", "protocol")]
        cases += [("failed", "provider_auth"), ("question", "endpoint_zero")]
        cases += [("failed", "reported_failure")]
        cases += [("failed", "blank_report"), ("failed", "stale_failed")]
        cases += [("completed", "provenance")]
        for reported_status, flaw in cases:
            with self.subTest(reported_status=reported_status, flaw=flaw):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)
                patch = "diff --git a/scoped.txt b/scoped.txt\n"

                def handler(command):
                    if command.purpose == "codex-health":
                        return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                    if command.purpose == "codex-prepare":
                        return CommandOutcome(0, b'{"state":"created"}')
                    acceptance = self.acceptance(engine, task)
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, json.dumps(acceptance).encode())
                    if command.purpose == "codex-status":
                        return CommandOutcome(0, json.dumps({"state": "done", "acceptance": acceptance}).encode())
                    if command.purpose not in CODEX_RESULT_PURPOSES:
                        return None
                    state = engine.task(task.task_id)
                    result = {
                        "schema_version": 2,
                        "task_id": task.task_id,
                        "packet_sha256": state.packet_sha256,
                        "generation": 1,
                        "status": reported_status,
                        "commit": "c" * 40 if reported_status == "completed" else None,
                        "branch": "stale-branch" if reported_status == "completed" else None,
                        "diff_sha256": "d" * 64 if reported_status == "completed" else None,
                        "report": "Stale provider protocol output.",
                        "questions": (
                            [{"kind": "clarification", "text": "Expand scope?"}]
                            if reported_status == "question"
                            else []
                        ),
                        "worker_receipts": [],
                        "exit_code": 70 if reported_status == "failed" else 0,
                    }
                    meta = {
                        "task_id": task.task_id,
                        "project": acceptance["project"],
                        "attempt": 1,
                        "payload_sha256": acceptance["payload_sha256"],
                        "acceptance_token": acceptance["acceptance_token"],
                        "acceptance": acceptance,
                        "state": "done",
                        "mode": "write",
                        "exit_code": 0,
                        "base": state.packet["base_sha"],
                        "base_is_ancestor": True,
                        "worktree_dirty": False,
                        "commit": "b" * 40,
                        "branch": state.packet["branch"],
                        "branch_matches": True,
                        "commit_count": 1,
                        "single_non_merge_commit": True,
                        "exact_base_parent": True,
                        "scope_ok": True,
                        "scope_violations": [],
                        "changed_path_count": 1,
                        "changed_paths_complete": True,
                        "changed_paths": ["scoped.txt"],
                        "committed_generated_paths": [],
                        "recovery_patch_complete": True,
                        "finalizer_preserved_patch": True,
                        "diff_sha256": hashlib.sha256(patch.encode()).hexdigest(),
                    }
                    if flaw == "provider_auth":
                        meta.update(state="failed", exit_code=77)
                    elif flaw == "endpoint_zero":
                        meta.update(state="failed", exit_code=0)
                    elif flaw == "reported_failure":
                        meta.update(state="failed", exit_code=70)
                        result["report"] = "The live test requires unavailable SSH access. No key was created."
                    elif flaw in {"blank_report", "stale_failed"}:
                        meta.update(state="failed", exit_code=70)
                        if flaw == "blank_report":
                            result["report"] = " \n\t "
                        else:
                            result.update(generation=0, report="Old failure from an earlier question round")
                    elif flaw == "protocol":
                        result["task_id"] = "task-00000000-0000-4000-8000-000000000000"
                    elif flaw and flaw != "provenance":
                        meta[flaw] = {"scope_ok": False, "worktree_dirty": True,
                                      "diff_sha256": "e" * 64}[flaw]
                    final = "Stale provider protocol output."
                    agent_result = json.dumps(result, sort_keys=True, separators=(",", ":"))
                    transport_stderr = b""
                    if flaw == "provider_auth":
                        agent_result = ""
                        final = "Partial work."
                        transport_stderr = b"sk-fixture-private-log"
                    if flaw == "scope_ok":
                        final = "Codex provider authentication failed (HTTP 401)."
                    return terminal_reply(
                        command, meta=meta, final=final, patch=patch, agent_result=agent_result,
                        transport_stderr=transport_stderr,
                    )

                with (unittest.mock.patch("fleet_marshal.engine._validate_provenance", side_effect=AiLinkError("invalid proof"))
                      if flaw == "provenance" else nullcontext()):
                    outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
                if flaw:
                    self.assertEqual(outcome.status, "failed")
                    stored = engine.load_result(task.task_id)
                    paths = [item["path"] for item in stored["artifacts"]]
                    if flaw in {"blank_report", "stale_failed"}:
                        self.assertIn("cause not classified" if flaw == "blank_report"
                                      else "protocol result is invalid", stored["final"])
                        self.assertNotIn("Old failure from an earlier", stored["final"])
                        self.assertEqual(engine.task(task.task_id).open_questions(), [])
                        self.assertIn("preserved-work.patch", paths)
                        continue
                    if flaw == "reported_failure":
                        self.assertIn("Endpoint returned exit 70", stored["final"])
                        self.assertIn("requires unavailable SSH access", stored["final"])
                        self.assertIn("not independently verified", stored["final"])
                        self.assertNotIn("cause not classified", stored["final"])
                        self.assertIn("executor-final.txt", paths)
                        self.assertIn("result.json", paths)
                        self.assertIn("preserved-work.patch", paths)
                        self.assertEqual(engine.task(task.task_id).open_questions(), [])
                        continue
                    if flaw == "endpoint_zero":
                        self.assertIn('exit 0', stored['final'])
                        self.assertNotIn('exit 70', stored['final'])
                        self.assertIn('executor-final.txt', paths)
                        self.assertIn('preserved-work.patch', paths)
                        continue
                    if flaw == "provider_auth":
                        self.assertIn("preserved-work.patch", paths, stored["final"])
                        self.assertNotIn("result.patch", paths)
                        self.assertIsNone(stored.get("provenance"))
                        self.assertIn("authentication/permission failure (exit 77)", stored["final"])
                        self.assertIn(f"alink rescue {task.task_id}", stored["final"])
                        self.assertNotIn("sk-fixture-private-log", stored["stdout"] + stored["stderr"])
                        self.assertEqual((Path(stored["directory"]) / "artifacts/preserved-work.patch").read_text(), patch)
                        continue
                    self.assertNotIn("result.patch", paths)
                    recovery = "preserved-work.patch" if flaw in {"protocol", "provenance"} else "rejected-result.patch"
                    self.assertIn(recovery, paths, stored["final"])
                    self.assertEqual((Path(stored['directory']) / 'artifacts' / recovery).read_text(), patch)
                    self.assertIn(f"alink rescue {task.task_id}", stored["final"])
                    if flaw == "scope_ok":
                        self.assertIn("authorized scope", stored["final"])
                        self.assertNotIn("authentication", stored["final"])
                        self.assertIn("Executor exit 0", stored["final"])
                        self.assertNotIn("cause not classified", stored["final"])
                        self.assertIn("AI-Link result exit 70", stored["final"])
                        self.assertEqual(stored["exit_code"], 70)
                        self.assertNotIn("executor failed", stored["final"].lower())
                    continue
                self.assertEqual(outcome.status, "completed")
                current = engine.task(task.task_id)
                self.assertEqual(current.status, "completed")
                self.assertEqual(current.result["result_sha"], "b" * 40)
                self.assertEqual(current.open_questions(), [])
                stored = engine.load_result(task.task_id)
                self.assertIn("verified the completed scoped commit", stored["final"])
                self.assertIn("result.patch", [item["path"] for item in stored["artifacts"]])
                if reported_status == "completed":
                    self.assertIn("Stale provider protocol output.", stored["final"])
                self.assertIn("result.json", [item["path"] for item in stored["artifacts"]])

    def test_lost_reply_after_result_record_reuses_payload_and_result_generation(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, json.dumps(acceptance).encode())
            if command.purpose not in CODEX_RESULT_PURPOSES:
                return None
            state = engine.task(task.task_id)
            result = {
                "schema_version": 2,
                "task_id": task.task_id,
                "packet_sha256": state.packet_sha256,
                "generation": 1,
                "status": "question",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": "The exact attempt needs an owner decision.",
                "questions": [
                    {"kind": "clarification", "text": "Preserve this work?"}
                ],
                "worker_receipts": [],
                "exit_code": 0,
            }
            meta = {
                "task_id": task.task_id,
                "project": acceptance["project"],
                "attempt": 1,
                "payload_sha256": acceptance["payload_sha256"],
                "acceptance_token": acceptance["acceptance_token"],
                "acceptance": acceptance,
                "state": "waiting",
                "mode": "write",
                "exit_code": 0,
            }
            return terminal_reply(
                command, meta=meta,
                agent_result=json.dumps(result, sort_keys=True, separators=(",", ":")),
            )

        executor = FakeExecutor(handler=handler)
        original_append = engine._append

        def lose_reply(task_id, event, payload, key):
            original_append(task_id, event, payload, key)
            if event == "run_result_recorded":
                raise RuntimeError("injected lost reply after durable result")

        engine._append = lose_reply
        with self.assertRaisesRegex(RuntimeError, "injected lost reply"):
            engine.execute(task.task_id, executor)
        engine._append = original_append

        stranded = engine.task(task.task_id)
        self.assertEqual(stranded.status, "running")
        self.assertEqual(len(stranded.results), 1)
        payload_before_retry = execution_payload(stranded, "codex")

        retried = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, retried)
        self.assertEqual(outcome.status, "waiting")
        self.assertEqual(len(engine.task(task.task_id).results), 1)
        self.assertEqual(
            payload_before_retry,
            execution_payload(engine.task(task.task_id), "codex"),
            "a question remains bound to the one detached provider invocation",
        )
        self.assertEqual(
            payload_before_retry,
            execution_payload(stranded, "codex"),
            "the exact accepted provider payload must not advance after result persistence",
        )
        self.assertNotIn("codex-start", self.purposes(retried))

        engine.cancel(task.task_id, "owner closes the diagnostic question")
        cancelled = self.executor(
            **{
                "codex-cancel": CommandOutcome(
                    0, b'{"state":"already-done","provider":"terminal"}'
                )
            }
        )
        self.assertEqual(
            engine.reconcile_cancel(task.task_id, cancelled).status, "cancelled"
        )
        cancel_call = next(
            call for call in cancelled.calls if call.purpose == "codex-cancel"
        )
        self.assertEqual(
            cancel_call.argv[-1], hashlib.sha256(payload_before_retry).hexdigest()
        )

    def test_a_lost_accepted_reply_recovers_the_same_provider_without_restarting(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        first = self.executor(
            **{
                "codex-start": CommandOutcome(255, b"", b"client_loop: send disconnect"),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            }
        )
        self.assertEqual(engine.execute(task.task_id, first).status, "running")
        self.assertTrue(engine.task(task.task_id).prompt_accepted)

        second = self.executor(
            **{
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
            }
        )
        engine.execute(task.task_id, second)
        self.assertNotIn("codex-start", self.purposes(second))
        accepted = [
            record
            for record in engine.ledger.read_verified()
            if record["event"] == "prompt_accepted"
        ]
        self.assertEqual(len(accepted), 1, "acceptance is recorded once, not per poll")

    def test_a_lost_reply_survives_exact_lease_reclaim(self):
        """A reclaimer adopts the first start fence; it cannot mint a duplicate."""
        moment = dt.datetime.now(dt.timezone.utc)
        first = self.engine(clock=lambda: moment, executor_id="scheduler-a")
        task = self.codex_task(first)
        claimed = first.claim(MAC_CODEX, task_id=task.task_id)
        original_lease = claimed.lease["lease_id"]
        first.execute(
            task.task_id,
            self.executor(
                **{
                    "codex-start": CommandOutcome(255, b"", b"connection lost"),
                    "codex-get": CommandOutcome(69, b"", b"not ready"),
                    "codex-status": CommandOutcome(0, b'{"state":"starting"}'),
                }
            ),
        )
        receipt = self.accepted_bytes(first, task)
        self.assertEqual(
            json.loads(receipt)["capability"]["lease_id"], original_lease
        )

        later = self.engine(
            clock=lambda: moment + dt.timedelta(hours=2),
            executor_id="scheduler-b",
        )
        later.reap()
        reclaimed = later.claim(MAC_CODEX, task_id=task.task_id)
        self.assertNotEqual(reclaimed.lease["lease_id"], original_lease)
        outcome = later.execute(
            task.task_id,
            self.executor(
                **{
                    "codex-start": CommandOutcome(0, receipt),
                    "codex-get": CommandOutcome(69, b"", b"not ready"),
                    "codex-status": CommandOutcome(
                        0,
                        json.dumps(
                            {"state": "running", "acceptance": json.loads(receipt)}
                        ).encode(),
                    ),
                }
            ),
        )
        self.assertEqual(outcome.status, "running")
        self.assertTrue(later.task(task.task_id).prompt_accepted)
        self.assertEqual(later.task(task.task_id).attempt, 1)

    def test_historical_acceptance_fences_reset_for_new_attempt(self):
        engine = self.engine()
        task = self.codex_task(engine)
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        lease = claimed.lease
        pair = (lease["lease_id"], lease["lease_owner"])
        self.assertEqual(claimed.attempt_lease_fences, {pair})
        with engine.ledger.transaction(True) as txn:
            txn.append("task_failed", task.task_id, dict(reason="fixture", stage="execute",
                       exit_code=70, result_id=None, attempt=1), "fixture-failed")
        retried = engine.retry(task.task_id, "fixture retry").task
        self.target_preflight(engine, retried)
        retried = engine.task(task.task_id)
        if retried.status == "awaiting_approval":
            engine.approve(retried.task_id, retried.packet_sha256)
        second = engine.claim(MAC_CODEX, task_id=task.task_id)
        self.assertEqual(second.attempt, 2)
        self.assertNotIn(pair, second.attempt_lease_fences)
        receipt = self.acceptance(engine, task)
        receipt["capability"].update(lease_id=pair[0], lease_owner=pair[1])
        engine.execute(task.task_id, self.executor(**{
            "codex-start": CommandOutcome(0, json.dumps(receipt).encode()),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
            "codex-status": CommandOutcome(0, b'{"state":"starting"}'),
        }))
        self.assertFalse(engine.task(task.task_id).prompt_accepted)

    def test_first_acceptance_after_reclaim_uses_the_new_authorized_fence(self):
        moment = dt.datetime.now(dt.timezone.utc)
        first = self.engine(clock=lambda: moment, executor_id="scheduler-a")
        task = self.codex_task(first)
        first.claim(MAC_CODEX, task_id=task.task_id)
        first.execute(task.task_id, self.executor(**{
            "codex-start": CommandOutcome(255, b"", b"connection lost before acceptance"),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
            "codex-status": CommandOutcome(0, b'{"state":"starting"}'),
        }))
        later = self.engine(clock=lambda: moment + dt.timedelta(hours=2), executor_id="scheduler-b")
        later.reap()
        reclaimed = later.claim(MAC_CODEX, task_id=task.task_id)
        receipt = self.acceptance(later, task)
        receipt["capability"].update(lease_id=reclaimed.lease["lease_id"], lease_owner=reclaimed.lease["lease_owner"])
        body = json.dumps(receipt).encode()
        outcome = later.execute(task.task_id, self.executor(**{
            "codex-start": CommandOutcome(0, body),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
            "codex-status": CommandOutcome(0, json.dumps({"state": "running", "acceptance": receipt}).encode()),
        }))
        self.assertEqual(outcome.status, "running")
        self.assertTrue(later.task(task.task_id).prompt_accepted)
        self.assertEqual(later.task(task.task_id).attempt, 1)
        third = self.engine(clock=lambda: moment + dt.timedelta(hours=4), executor_id="scheduler-c")
        third.reap()
        current = third.claim(MAC_CODEX, task_id=task.task_id)
        # Liveness still verifies B's acceptance after C reclaims the same run.
        third._record_provider_acceptance(current, third._codex_adapter(current),
            receipt["payload_sha256"], body, verify_existing=True)

    def test_an_endpoint_that_forgets_an_accepted_attempt_fails_rather_than_restarting(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine.execute(
            task.task_id,
            self.executor(
                **{
                    "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
                    "codex-get": CommandOutcome(69, b"", b"not ready"),
                    "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
                }
            ),
        )
        transport_secret = "fx-absence"
        forgetful = self.executor(
            **{
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(
                    0,
                    b'{"state":"absent"}',
                    transport_secret.encode(),
                ),
            }
        )
        outcome = engine.execute(task.task_id, forgetful)
        self.assertEqual(outcome.status, "failed")
        self.assertNotIn("codex-start", self.purposes(forgetful))
        self.assertIn("already accepted", engine.task(task.task_id).failure["reason"])
        stored = engine.load_result(task.task_id)
        self.assertNotIn(transport_secret, json.dumps(stored, sort_keys=True))
        self.assertNotIn(
            self.acceptance(engine, task)["acceptance_token"],
            json.dumps(stored, sort_keys=True),
        )
        self.assertEqual(stored["artifacts"], [])

    def test_acceptance_bound_to_another_task_is_rejected(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        executor = self.executor(
            **{
                "codex-start": CommandOutcome(0, BOUND_ELSEWHERE),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(
                    0,
                    json.dumps(
                        {"state": "running", "acceptance": json.loads(BOUND_ELSEWHERE)}
                    ).encode(),
                ),
            }
        )
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "running")
        state = engine.task(task.task_id)
        self.assertFalse(state.prompt_accepted)
        self.assertEqual(state.provider_start_failures, 1)
        self.assertEqual(state.summary()["execution_phase"], "starting")

    def test_acceptance_with_wrong_attempt_plan_jti_route_or_lease_is_rejected(self):
        for mutation in (
            lambda receipt: receipt.update(attempt=2),
            lambda receipt: receipt.update(plan_sha256="d" * 64),
            lambda receipt: receipt["capability"].update(jti="not-a-jti"),
            lambda receipt: receipt["capability"].update(endpoint="other-endpoint"),
            lambda receipt: receipt["capability"].update(lease_id="other-lease"),
        ):
            with self.subTest(mutation=mutation):
                engine = self.engine()
                task = self.codex_task(engine)
                engine.claim(MAC_CODEX, task_id=task.task_id)
                receipt = self.acceptance(engine, task)
                mutation(receipt)
                body = json.dumps(receipt).encode()
                status = json.dumps(
                    {"state": "running", "acceptance": receipt}
                ).encode()
                outcome = engine.execute(
                    task.task_id,
                    self.executor(
                        **{
                            "codex-start": CommandOutcome(0, body),
                            "codex-get": CommandOutcome(69, b"", b"not ready"),
                            "codex-status": CommandOutcome(0, status),
                        }
                    ),
                )
                self.assertEqual(outcome.status, "running")
                self.assertFalse(engine.task(task.task_id).prompt_accepted)


class CancelDuringAmbiguousStartTests(ProStartLifecycleCase):
    def test_memory_without_endpoint_session_cancels_as_provider_absent(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        engine._execution_tokens[claimed.task_id] = (
            str(claimed.lease["lease_id"]), str(claimed.lease["lease_owner"])
        )
        engine._record_memory(claimed, engine._memory_for(claimed, self.executor()))
        self.assertIsNotNone(engine.task(task.task_id).memory)
        self.assertIsNone(engine.task(task.task_id).session)
        engine.cancel(task.task_id, "owner cancelled before execution")
        executor = FakeExecutor()
        outcome = engine.reconcile_cancel(task.task_id, executor)
        self.assertEqual(outcome.status, "cancelled")
        self.assertEqual(executor.calls, [])

    def test_exhausted_finalizer_fails_durably_without_a_third_start(self):
        self.check_exhausted_finalizer({"finalizer_attempts": 2}, "exhausted two attempts")

    def test_repeated_broken_admission_on_old_worker_stops_resume(self):
        self.check_exhausted_finalizer({
            "finalizer_attempts": 0, "finalizer_admission_failures": 2,
            "last_finalizer_admission_error": 70,
        }, "could not claim a provider slot (exit 70)")

    def check_exhausted_finalizer(self, counters, reason):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(69, b"", b"not ready")
            if command.purpose == "codex-status":
                state = engine.task(task.task_id)
                recovery = {
                    "work_preserved": True,
                    "worktree": "/safe/preserved/worktree",
                    "branch": state.packet["branch"],
                    "base": state.packet["base_sha"],
                    "head": state.packet["base_sha"],
                    "patch_sha256": "d" * 64,
                    "recovery_patch_complete": True,
                    "final_sha256": "e" * 64,
                    "changed_paths": ["README.md"],
                    "generated_paths": [],
                    **counters,
                }
                return CommandOutcome(
                    0,
                    json.dumps(
                        {
                            "state": "needs_finalize",
                            "acceptance": self.acceptance(engine, task),
                            "recovery": recovery,
                            "running": False,
                        }
                    ).encode(),
                )
            return None

        executor = FakeExecutor(handler=handler)
        outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed")
        self.assertEqual(engine.task(task.task_id).status, "failed")
        self.assertEqual(self.purposes(executor).count("codex-start"), 1)
        stored = engine.load_result(task.task_id)
        self.assertIn(reason, stored["final"])
        self.assertNotIn(
            self.acceptance(engine, task)["acceptance_token"],
            json.dumps(stored, sort_keys=True),
        )
        self.assertEqual(stored["artifacts"], [])

    def test_needs_finalize_attempt_remains_scheduler_resumable(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(69, b"", b"not ready")
            if command.purpose == "codex-status":
                state = engine.task(task.task_id)
                return CommandOutcome(
                    0,
                    json.dumps(
                        {
                            "state": "needs_finalize",
                            "acceptance": self.acceptance(engine, task),
                            "recovery": {
                                "work_preserved": True,
                                "worktree": "/safe/preserved/worktree",
                                "branch": state.packet["branch"],
                                "base": state.packet["base_sha"],
                                "head": state.packet["base_sha"],
                                "patch_sha256": "d" * 64,
                                "recovery_patch_complete": True,
                                "final_sha256": "e" * 64,
                                "changed_paths": ["README.md"],
                                "generated_paths": [],
                                "finalizer_attempts": 1,
                            },
                            "running": True,
                        }
                    ).encode(),
                )
            return None

        outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
        self.assertEqual(outcome.status, "needs_finalize")
        self.assertEqual(engine.task(task.task_id).status, "needs_finalize")
        self.assertEqual(
            [state.task_id for state in engine.resumable(MAC_CODEX)],
            [task.task_id],
        )
        # Scheduler re-entry changes status to running; the recorded recovery
        # boundary still belongs to this attempt. A later finalizer counter
        # must not collide with the first event's idempotency key.
        original_finalization = engine.task(task.task_id).finalization.copy()
        live_state = engine.task(task.task_id)
        from fleet_marshal.util import now_iso
        engine._append(task.task_id, "lease_expired", {
            "lease_id": live_state.lease["lease_id"], "observed_at": now_iso(),
            "reason": "test scheduler restart", "attempt": live_state.attempt,
        }, "test-finalization-reclaim")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        def resumed_handler(command):
            result = handler(command)
            if command.purpose == "codex-status":
                payload = json.loads(result.stdout)
                payload["recovery"]["finalizer_attempts"] = 2
                payload["running"] = False
                return CommandOutcome(0, json.dumps(payload).encode())
            return result
        outcome = engine.execute(task.task_id, FakeExecutor(handler=resumed_handler))
        self.assertEqual(outcome.status, "failed")
        self.assertIn("exhausted two attempts", engine.load_result(task.task_id)["final"])
        self.assertEqual(engine.task(task.task_id).finalization, original_finalization)

    def test_missing_or_malformed_recovery_fails_durably_without_repolling(self):
        for recovery in (None, {"finalizer_attempts": "broken"}):
            with self.subTest(recovery=recovery):
                engine = self.engine()
                task = self.codex_task(engine, mode="implement")
                engine.claim(MAC_CODEX, task_id=task.task_id)

                def handler(command):
                    if command.purpose == "codex-health":
                        return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                    if command.purpose == "codex-prepare":
                        return CommandOutcome(0, b'{"state":"created"}')
                    if command.purpose == "codex-start":
                        return CommandOutcome(0, self.accepted_bytes(engine, task))
                    if command.purpose == "codex-get":
                        return CommandOutcome(69, b"", b"not ready")
                    if command.purpose == "codex-status":
                        return CommandOutcome(
                            0,
                            json.dumps(
                                {
                                    "state": "needs_finalize",
                                    "acceptance": self.acceptance(engine, task),
                                    "recovery": recovery,
                                    "running": False,
                                }
                            ).encode(),
                        )
                    return None

                executor = FakeExecutor(handler=handler)
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "failed")
                self.assertEqual(engine.task(task.task_id).status, "failed")
                self.assertEqual(self.purposes(executor).count("codex-start"), 1)
                stored = engine.load_result(task.task_id)
                self.assertIn(
                    "remote marker/worktree", stored["final"]
                )
                self.assertNotIn(
                    self.acceptance(engine, task)["acceptance_token"],
                    json.dumps(stored, sort_keys=True),
                )
                self.assertEqual(stored["artifacts"], [])

    def test_implement_cancel_uses_the_exact_same_payload_as_start(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        self.assertIsNotNone(claimed)
        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(69, b"", b"not ready")
            if command.purpose == "codex-status":
                return CommandOutcome(0, self.running_bytes(engine, task))
            return None

        started = FakeExecutor(handler=handler)
        self.assertEqual(engine.execute(task.task_id, started).status, "running")
        self.assertIsNotNone(engine.task(task.task_id).session)
        start = next(call for call in started.calls if call.purpose == "codex-start")
        expected_sha = hashlib.sha256(start.stdin).hexdigest()

        engine.cancel(task.task_id, "owner stopped the implementation")
        executor = self.executor(
            **{
                "codex-cancel": CommandOutcome(
                    0, b'{"state":"done","provider":"absent"}'
                )
            }
        )
        self.assertEqual(engine.reconcile_cancel(task.task_id, executor).status, "cancelled")
        cancel = next(call for call in executor.calls if call.purpose == "codex-cancel")
        self.assertEqual(cancel.argv[-1], expected_sha)

    def test_cancel_stops_the_retries_and_records_the_provider_receipt(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        ambiguous = self.executor(
            **{
                "codex-start": CommandOutcome(255, b"", b"broken pipe"),
                "codex-get": CommandOutcome(69, b"", b"not ready"),
                "codex-status": CommandOutcome(0, b'{"state":"starting"}'),
            }
        )
        engine.execute(task.task_id, ambiguous)
        self.assertEqual(engine.task(task.task_id).provider_start_failures, 1)

        engine.cancel(task.task_id, "the owner stopped an ambiguous start")
        self.assertEqual(engine.task(task.task_id).status, "cancelling")
        cancelling = self.executor(
            **{
                "codex-cancel": CommandOutcome(
                    0,
                    json.dumps(
                        {
                            "state": "done",
                            "provider": "absent",
                            "meta": {"state": "crashed", "exit_code": 70},
                        }
                    ).encode(),
                )
            }
        )
        outcome = engine.reconcile_cancel(task.task_id, cancelling)
        self.assertEqual(outcome.status, "cancelled")
        self.assertEqual(self.purposes(cancelling), ["codex-cancel"])
        self.assertEqual(engine.task(task.task_id).status, "cancelled")


if __name__ == "__main__":
    unittest.main()
