"""Remote capacity grows only when the centre explicitly configures it."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX, remote_quota_full
from fleet_marshal.errors import AiLinkError
from fleet_marshal.registry import load_registry


class RemoteCapacityTests(unittest.TestCase):
    def registry(self, **settings):
        value = dict(schema_version=1, repositories={
            "demo": {"hosts": {"node-a": {"path": "/tmp/demo",
                "remote": "https://github.com/example-org/demo.git"}}}}, agents={
            "claude@partner": dict(account="ai-link-partner", transport="command",
                                   repositories=["demo"], **settings)})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_text(json.dumps(value))
            return load_registry(path)

    def test_explicit_limit_accepts_sixteen_and_rejects_zero_and_seventeen(self):
        for limit in (1, 3, 8, 16):
            with self.subTest(limit=limit):
                self.assertEqual(self.registry(max_concurrent=limit).agents[
                    "claude@partner"]["max_concurrent"], limit)
        for limit in (0, 17):
            with self.subTest(limit=limit), self.assertRaisesRegex(
                    AiLinkError, "max_concurrent must be between 1 and 16"):
                self.registry(max_concurrent=limit)

    def test_configured_eighth_runs_ninth_waits_and_default_stays_three(self):
        def task(name, host, status, root=None):
            return SimpleNamespace(task_id=name, lane=MAC_CODEX, status=status,
                packet=dict(source_agent="claude", source_host=host,
                            delegation_authority=dict(root_task_id=root or name)))
        for settings, limit in (({}, 3), ({"max_concurrent": 8}, 8)):
            with self.subTest(settings=settings):
                policies = self.registry(**settings).agents
                root = task("root", "partner", "completed")
                active = [task(str(i), CODEX_MAC, "running", "root") for i in range(limit - 1)]
                candidate = task("candidate", "partner", "queued")
                owner = task("owner", COORDINATOR, "queued")
                states = {s.task_id: s for s in [root, *active, candidate, owner]}
                self.assertFalse(remote_quota_full(states, candidate, policies))
                extra = task("last-slot", "partner", "running")
                states[extra.task_id] = extra
                self.assertTrue(remote_quota_full(states, candidate, policies))
                self.assertFalse(remote_quota_full(states, owner, policies))
