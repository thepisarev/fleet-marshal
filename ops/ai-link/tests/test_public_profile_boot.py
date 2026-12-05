"""Exercise public profile imports and diagnostics in a fresh interpreter."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


PACKAGE_ROOT = Path(__file__).resolve().parents[1]

IMPORT_MODULES = """
import importlib
from pathlib import Path

from ai_link.core_profile import COORDINATOR, PROFILE
from ai_link.delegation import DOMESTIC_LANES, LEGACY_GRANT_DEFAULTS
from ai_link.engine import HeavyWorkerAdapter
from ai_link.errors import UsageError
from ai_link.lanes import lane_for
from ai_link.topology import recorded_kind
from unittest.mock import patch

assert PROFILE.name == "public", PROFILE.name
assert PROFILE.worker_adapter is None
assert all(lane["agent"] != "worker" for lane in PROFILE.lanes)
assert all((lane["agent"], lane["host"]) != ("grok", "local") for lane in PROFILE.lanes)
standalone_review = lane_for("grok", "local")
assert standalone_review not in DOMESTIC_LANES
assert standalone_review not in LEGACY_GRANT_DEFAULTS["allowed_lanes"]
assert standalone_review not in LEGACY_GRANT_DEFAULTS["allowed_fallback_lanes"]
assert recorded_kind(lane_for("claude", COORDINATOR)).agent_boundary("claude")

with patch("ai_link.core_profile.importlib.import_module") as load:
    try:
        HeavyWorkerAdapter("demo")
    except UsageError:
        pass
    else:
        raise AssertionError("public installation exposed a worker adapter")
    load.assert_not_called()

for source in sorted(Path("ai_link").rglob("*.py")):
    parts = source.with_suffix("").parts
    name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
    importlib.import_module(name)
"""

CHECK_PROFILE_DEFAULTS = """
from ai_link.errors import ForbiddenError
from ai_link.evidence import POLICIES, run
from ai_link.marshal_output import LABELS, public_text

assert POLICIES == {}
assert LABELS == {}
assert public_text("mac-node-codex at /home/demo/state") == "mac-node-codex at <configured path>"
try:
    run(repo="demo", root_task_id="root", task_id="task", attempt=1,
        profile="investigate-readonly", operation="health", target="health")
except ForbiddenError as error:
    assert str(error) == "repository has no installed investigator evidence policy"
else:
    raise AssertionError("public installation unexpectedly allowed investigator evidence")
"""

CHECK_MAC_LANE = """
from ai_link.adapters.codex_pro import CodexProAdapter
from ai_link.core_profile import CODEX_LINUX, CODEX_MAC
from ai_link.delegation import shares_pro_codex_pool
from ai_link.errors import AiLinkError
from ai_link.events import RESULT_PATH, SCHEMA_VERSION, TARGETED_TEST_POLICY, validate_packet
from ai_link.lanes import lane_for
from ai_link.state import TaskState, terminal_cleanup_binding
from ai_link.util import sha256_text

lane = lane_for("codex", CODEX_MAC)
linux_lane = lane_for("codex", CODEX_LINUX)
task_id = "task-12345678-1234-4234-8234-123456789abc"
prompt = "Update the report builder."
packet = {
    "schema_version": SCHEMA_VERSION,
    "task_id": task_id,
    "created_at": "2026-12-04T12:00:00Z",
    "mode": "implement",
    "repo": "demo",
    "repo_identity": "example/demo",
    "base_sha": "a" * 40,
    "source_agent": "owner",
    "source_host": "local",
    "target_agent": "codex",
    "target_host": CODEX_MAC,
    "lane": lane,
    "scope": ["src"],
    "memory_policy": "clean",
    "prompt": prompt,
    "prompt_sha256": sha256_text(prompt),
    "branch": "example-branch",
    "worktree": "/worktrees/demo",
    "result_path": RESULT_PATH,
    "parent_task_id": None,
    "delegation_depth": 0,
    "max_attempts": 1,
    "dedupe_key": None,
    "provider_policy": "wait",
    "fallback_lanes": [],
    "test_policy": TARGETED_TEST_POLICY,
    "binding_facts": {"canonical_remote": "", "repo_path": "/checkout/demo",
                      "base_sha_present": True, "worktree_dirty": False},
}
assert CodexProAdapter().lane == lane
assert shares_pro_codex_pool(packet, packet)
assert not shares_pro_codex_pool(packet, {**packet, "lane": linux_lane})
assert validate_packet(packet) == packet
try:
    validate_packet({**packet, "fallback_lanes": [linux_lane]})
except AiLinkError as error:
    assert str(error) == f"packet.test_policy requires the {lane} lane without fallback"
else:
    raise AssertionError("targeted test policy unexpectedly allowed a fallback")

state = TaskState(task_id, "failed", packet, "a" * 64, "", "", attempt=1)
assert terminal_cleanup_binding(state) == {
    "session_id": task_id, "workdir": "demo", "adapter": "heavy-codex",
}
"""

RUN_ENGINE = """
from pathlib import Path

from ai_link.core_profile import CODEX_LINUX, COORDINATOR
from ai_link.engine import Engine
from ai_link.errors import UnavailableError
from ai_link.lanes import lane_for
from ai_link.ledger import Store
from ai_link.registry import Registry
from ai_link.scheduler import Scheduler
from ai_link.state import TaskState
from ai_link.topology import legacy_topology

engine = Engine(
    store=Store(Path("state")),
    registry=Registry({"repositories": {}}, Path("registry.json")),
    topology=legacy_topology(),
    question_ttl=60,
)
identity = "12345678-1234-4234-8234-123456789abc"
task_id = "task-" + identity
lane = lane_for("claude", COORDINATOR)
for mode, subdir in [("implement", "ai-link"), ("review", "ai-link-review")]:
    state = TaskState(task_id, "prepared", {"mode": mode, "lane": lane}, "a" * 64, "", "")
    expected = Path("/home/marshal-agent/worktrees") / subdir / identity
    assert engine.execution_workdir(state) == expected

lane = lane_for("codex", CODEX_LINUX)
state = TaskState(task_id, "queued", {"lane": lane}, "a" * 64, "", "")
try:
    engine.execution_route(state)
except UnavailableError as error:
    assert str(error) == "linux-node-codex has no schedulable served node for preflight"
else:
    raise AssertionError("inventory-only lane unexpectedly has a legacy route")
assert Scheduler(engine, lanes=[lane]).lanes == []
"""

RUN_CLI = """
from pathlib import Path
import sys
from unittest.mock import patch

from ai_link import config
from ai_link.cli import run_cli

# Use fixture state even on a machine with system-wide configuration.
with patch.object(config, "config_path", return_value=Path("absent-config.json")):
    raise SystemExit(run_cli(sys.argv[1:]))
"""


class PublicProfileBootTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        package = self.root / "ai_link"
        shutil.copytree(
            PACKAGE_ROOT / "ai_link",
            package,
            ignore=shutil.ignore_patterns("private", "__pycache__", "*.pyc"),
        )

    def run_python(self, script, *args, marshal=False):
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("AI_LINK_")
        }
        env.update(HOME=str(self.root), AI_LINK_STATE_DIR=str(self.root / "state"))
        if marshal:
            env["AI_LINK_CLI_NAME"] = "marshal"
        result = subprocess.run(
            [sys.executable, "-E", "-B", "-c", script, *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_public_profile_imports(self):
        self.run_python(IMPORT_MODULES)

    def test_public_evidence_and_marshal_defaults(self):
        self.run_python(CHECK_PROFILE_DEFAULTS)

    def test_public_codex_uses_the_installed_mac_lane(self):
        self.run_python(CHECK_MAC_LANE)

    def test_public_engine_workdirs_and_unplaced_lane(self):
        self.run_python(RUN_ENGINE)

    def test_ai_link_help(self):
        self.assertIn("usage: ai-link", self.run_python(RUN_CLI, "--help"))

    def test_alink_does_not_offer_build_without_the_worker_profile(self):
        script = self.root / "bin" / "alink"
        script.parent.mkdir()
        shutil.copyfile(PACKAGE_ROOT / "bin" / "alink", script)

        env = {key: value for key, value in os.environ.items() if not key.startswith("AI_LINK_")}
        env["HOME"] = str(self.root)
        help_result = subprocess.run(
            [sys.executable, "-E", "-B", str(script), "--help"],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertNotIn("alink build", help_result.stdout)
        build_result = subprocess.run(
            [sys.executable, "-E", "-B", str(script), "build", "true"],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(build_result.returncode, 64, build_result.stderr)
        self.assertIn("unknown command: build", build_result.stderr)

    def test_marshal_reports_public_lanes(self):
        doctor = json.loads(self.run_python(RUN_CLI, "doctor", "--json", marshal=True))
        lanes = json.loads(self.run_python(RUN_CLI, "lanes", "--json", marshal=True))
        expected = {"coordinator-claude", "mac-node-codex", "linux-node-codex"}
        self.assertIsNone(doctor["registry"])
        self.assertEqual(set(doctor["lanes"]), expected)
        self.assertEqual({entry["lane"] for entry in lanes}, expected)


if __name__ == "__main__":
    unittest.main()
