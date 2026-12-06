"""Check path resolution through symlinks, resource gates on hosts without
/proc, and SSH argument validation when the gate executable is absent.
"""

from __future__ import annotations

import os
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.gates import DelegatedGate, KzHostGate, LaneCapacityGate, gate_for_lane
from fleet_marshal.naming import task_worktree
from fleet_marshal.provision import plan_worktree
from fleet_marshal.util import new_task_id, real_path

from .harness import BASE_SHA, PACKAGE_ROOT, TempCase


REMOTE = PACKAGE_ROOT / "bin" / "ai-link-remote"
TASK_ID = "task-00000000-0000-4000-8000-000000000000"


class CanonicalPathTests(TempCase):
    """A symlinked root is exactly what macOS hands every test that uses /tmp."""

    def setUp(self) -> None:
        super().setUp()
        self.real_root = self.root / "real"
        self.real_root.mkdir()
        self.linked_root = self.root / "linked"
        self.linked_root.symlink_to(self.real_root)

    def test_a_worktree_path_is_canonical_whichever_form_it_was_given(self):
        task_id = new_task_id()
        through_link = task_worktree(task_id, self.linked_root)
        through_real = task_worktree(task_id, self.real_root)
        self.assertEqual(through_link, through_real)
        self.assertEqual(through_link, real_path(through_link))

    def test_containment_holds_through_a_symlinked_root(self):
        task_id = new_task_id()
        plan = plan_worktree(
            mode="implement",
            repo_path=self.checkout,
            branch=f"ai-link/{task_id[len('task-'):]}",
            worktree=task_worktree(task_id, self.linked_root),
            base_sha=BASE_SHA,
        )
        # The command Git will actually run names the canonical path, so the
        # worktree it creates is the one the containment check approved.
        self.assertIn(str(real_path(self.real_root)), plan.create_argv()[-2])
        self.assertNotIn("linked", plan.create_argv()[-2])

    def test_a_worktree_inside_the_checkout_is_refused_through_a_symlink(self):
        """The guard must fire on the directory, not on the spelling."""
        task_id = new_task_id()
        linked_checkout = self.root / "checkout-link"
        linked_checkout.symlink_to(self.checkout)
        with self.assertRaises(Exception) as raised:
            plan_worktree(
                mode="implement",
                repo_path=linked_checkout,
                branch=f"ai-link/{task_id[len('task-'):]}",
                worktree=self.checkout / "inside",
                base_sha=BASE_SHA,
            )
        self.assertIn("must not live inside", str(raised.exception))

    def test_preflight_refuses_a_worktree_inside_the_checkout(self):
        from fleet_marshal.gitpreflight import run_preflight
        from fleet_marshal.naming import task_branch
        from fleet_marshal.registry import load_registry

        task_id = new_task_id()
        report = run_preflight(
            load_registry(self.registry_path),
            repo="demo",
            host=COORDINATOR,
            base_sha=BASE_SHA,
            mode="implement",
            branch=task_branch(task_id),
            worktree=self.checkout / "inside" / "here",
            git=self.fake_git(),
        )
        failed = {check.name for check in report.failures()}
        self.assertIn("task_worktree_outside_checkout", failed)


class HostGateTests(unittest.TestCase):
    """The gate has to be truthful on a machine it cannot measure."""

    def test_a_platform_without_procfs_checks_load_and_says_what_it_skipped(self):
        class Quiet(KzHostGate):
            def _load1(self) -> float:
                return 0.25

        decision = Quiet(platform="darwin").check()
        self.assertTrue(decision.ok)
        self.assertEqual(decision.facts["memory"], "unmeasured")
        self.assertIn("not measurable", decision.detail)
        self.assertIn("load1", decision.facts)

    def test_a_platform_without_procfs_still_refuses_a_loaded_host(self):
        class Loaded(KzHostGate):
            def _load1(self) -> float:
                return 99.0

        decision = Loaded(platform="darwin").check()
        self.assertFalse(decision.ok)
        self.assertIn("exceeds", decision.detail)

    def test_an_explicitly_named_procfs_still_fails_closed_when_unreadable(self):
        """A Linux host whose /proc cannot be read is a real problem."""
        decision = KzHostGate(proc=Path("/nonexistent-procfs")).check()
        self.assertFalse(decision.ok)
        self.assertIn("cannot read host resource state", decision.detail)

    def test_linux_takes_the_measured_path(self):
        if not sys.platform.startswith("linux"):  # pragma: no cover - macOS run
            self.skipTest("this assertion is about the production platform")
        decision = KzHostGate().check()
        if "cannot read host resource state" in decision.detail:
            self.skipTest("Linux measurement requires readable procfs")
        self.assertIn("available_mib", decision.facts)
        self.assertNotIn("memory", decision.facts)

    def test_a_remote_lane_never_measures_this_machine_at_all(self):
        gate = gate_for_lane(MAC_CODEX, 1, 0)
        self.assertIsInstance(gate, LaneCapacityGate)
        self.assertIsInstance(gate.inner, DelegatedGate)
        self.assertTrue(gate.check().ok)


class ClaimPortabilityTests(TempCase):
    def test_a_claim_succeeds_on_a_host_the_gate_cannot_measure(self):
        """A claim can proceed with memory recorded as unmeasured."""
        class Quiet(KzHostGate):
            def _load1(self) -> float:
                return 0.25

        engine = self.engine(gate=None, real_gate=False)
        engine.gate_override = None
        engine.host_gate = Quiet(platform="darwin")
        approved = self.approved(engine)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=approved.task.task_id)
        self.assertIsNotNone(claimed, "an unmeasurable host must not block every claim")
        self.assertEqual(claimed.status, "claimed")
        self.assertEqual(claimed.lease["gate"]["facts"]["memory"], "unmeasured")

    def test_the_lane_capacity_rule_still_applies_on_that_host(self):
        class Quiet(KzHostGate):
            def _load1(self) -> float:
                return 0.25

        engine = self.engine()
        engine.gate_override = None
        engine.host_gate = Quiet(platform="darwin")
        for index in range(PROFILE.lane(COORDINATOR_CLAUDE)["concurrency"]):
            running = self.approved(engine, prompt=f"Capacity task {index}.")
            self.assertIsNotNone(
                engine.claim(COORDINATOR_CLAUDE, task_id=running.task.task_id)
            )
        overflow = self.approved(engine, prompt="Update the ninth report.")
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE))
        self.assertEqual(engine.task(overflow.task.task_id).status, "queued")


class RemoteArgumentOrderTests(unittest.TestCase):
    """Argument validation must not depend on the transport being installed."""

    @classmethod
    def setUpClass(cls):
        transports = runpy.run_path(str(REMOTE))["ENDPOINT_TRANSPORTS"]
        mac_endpoints = {
            transport["provider"]: endpoint
            for endpoint, transport in transports.items()
            if transport["host"] == CODEX_MAC
        }
        # Keep exercising the read-agent request shape where it is installed.
        cls.provider = "grok" if "grok" in mac_endpoints else "codex"
        cls.endpoint = mac_endpoints[cls.provider]

    def run_start(self, task_id: str, *, stdin: bytes) -> subprocess.CompletedProcess:
        operands = [task_id, "1", "a" * 64]
        if self.provider == "codex":
            operands.insert(0, "demo")
        return subprocess.run(
            [sys.executable, str(REMOTE), self.provider, self.endpoint, "start", *operands],
            input=stdin, capture_output=True, check=False,
        )

    def test_an_empty_packet_is_refused_before_the_gate_is_consulted(self):
        result = self.run_start(TASK_ID, stdin=b"")
        self.assertIn(b"reads its payload from stdin", result.stderr)
        self.assertNotIn(b"gate is not installed", result.stderr)

    def test_an_oversized_packet_is_refused_before_the_gate_is_consulted(self):
        result = self.run_start(TASK_ID, stdin=b"x" * (512 * 1024 + 1))
        self.assertIn(b"exceeds 512 KiB", result.stderr)
        self.assertNotIn(b"gate is not installed", result.stderr)

    def test_a_malformed_task_id_is_refused_before_the_gate_is_consulted(self):
        result = self.run_start("../escape", stdin=b"packet")
        self.assertIn(b"task id is malformed", result.stderr)
        self.assertNotIn(b"gate is not installed", result.stderr)


class ResourceWarningTests(TempCase):
    """`-W error::ResourceWarning` must stay clean: no leaked descriptors."""

    def test_a_full_task_lifecycle_leaks_no_file_objects(self):
        script = self.root / "lifecycle.py"
        script.write_text(
            "\n".join(
                [
                    "import sys, warnings",
                    "warnings.simplefilter('error', ResourceWarning)",
                    f"sys.path.insert(0, {str(PACKAGE_ROOT)!r})",
                    f"sys.path.insert(0, {str(PACKAGE_ROOT / 'tests')!r})",
                    "import unittest",
                    "from tests.harness import TempCase",
                    "class Once(TempCase):",
                    "    def test_lifecycle(self):",
                    "        engine = self.engine()",
                    "        claimed = self.claimed(engine)",
                    "        self.write_result_file(claimed)",
                    "        engine.execute(claimed.task_id, self.coordinator_executor())",
                    "        engine.load_result(claimed.task_id)",
                    "        engine.ledger.read_verified()",
                    "raise SystemExit(0 if unittest.main(argv=['x','Once'], exit=False)"
                    ".result.wasSuccessful() else 1)",
                ]
            ),
            encoding="utf-8",
        )
        environment = os.environ.copy()
        environment["PYTHONWARNINGS"] = "error::ResourceWarning"
        environment["AI_LINK_HEARTBEAT_SECONDS"] = "3600"
        result = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(script)],
            capture_output=True,
            text=True,
            cwd=str(PACKAGE_ROOT),
            env=environment,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("ResourceWarning", result.stderr)


if __name__ == "__main__":
    unittest.main()
