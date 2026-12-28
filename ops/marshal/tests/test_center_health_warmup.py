"""Center upgrade health waits for the coordinator to warm up after a restart."""
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "install" / "center_upgrade.py"


def load():
    spec = importlib.util.spec_from_file_location("center_upgrade_under_test", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(MODULE.exists(), "center upgrade is part of the private center installer")
class HealthWarmupTests(unittest.TestCase):
    def setUp(self):
        self.mod = load()
        self.clock = [0.0]
        self.sleeps = []
        patch.object(self.mod.time, "monotonic", lambda: self.clock[0]).start()
        patch.object(self.mod.time, "sleep", self.sleep).start()
        patch.object(self.mod, "command", lambda *a, **k: None).start()
        self.addCleanup(patch.stopall)

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock[0] += seconds

    def status(self, available):
        return subprocess.CompletedProcess([], 0, json.dumps({"authority": {"available": available}}), "")

    def check(self, answers):
        self.asked = []
        calls = iter(answers)

        def run(args, timeout, check):
            self.asked.append(list(args))
            answer = next(calls)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with patch.object(self.mod, "run", run):
            try:
                self.mod.health(Path("/nonexistent-root"), {"runner_user": "ai-link-runner"}, {}, 0)
            except self.mod.UpgradeError as error:
                return error
            except Exception:  # later health steps are out of scope here
                return None
        return None

    def test_slow_start_is_awaited_instead_of_failing(self):
        error = self.check([subprocess.TimeoutExpired("ai-link", 90), self.status(False), self.status(True)])
        self.assertIsNone(error)
        self.assertEqual(self.sleeps, [10, 10])
        # The gate asks only for authority, not for the full ledger projection.
        self.assertIn("--authority-only", self.asked[0])

    def test_unavailable_after_the_warm_up_still_fails(self):
        forever = [self.status(False)] * 100
        error = self.check(forever)
        self.assertIsNotNone(error)
        self.assertIn("authority unavailable", str(error))
        self.assertLessEqual(sum(self.sleeps), self.mod.HEALTH_WARMUP_SECONDS + 10)


if __name__ == "__main__":
    unittest.main()
