"""Exercise the endpoint's live model/list cache across independent processes."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ENDPOINT = Path(__file__).resolve().parents[2] / "codex-worker/ai-link-codex-task"
PACKAGE = ENDPOINT.parent.parent / "marshal"


class CatalogReuseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.run = self.home / "run"
        (self.run / "task-locks").mkdir(mode=0o700, parents=True)
        source = ENDPOINT.read_text().split("catalog_has_model() {", 1)[1]
        self.script = source.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        self.binary = self.home / "codex"
        self.binary.write_text(f"#!{sys.executable}\n" + """
import json, pathlib, sys, time
home = pathlib.Path.home()
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    result = {}
    if request["method"] == "model/list":
        with (home / "calls").open("a") as out:
            print("lookup", file=out)
        time.sleep(0.15)
        models = (home / "models").read_text().splitlines()
        if (home / "rpc-error").exists():
            print(json.dumps({"id": request["id"], "error": {"message": "temporarily unavailable"}}),
                  flush=True)
            continue
        result = {"data": [{"model": model} for model in models]}
        if (home / "endless").exists():
            result["nextCursor"] = "more"
    print(json.dumps({"id": request["id"], "result": result}), flush=True)
""")
        self.binary.chmod(0o700)
        self.models = self.home / "models"
        self.models.write_text("gpt-6.2-astra\ngpt-6-sol")

    def check(self, model="gpt-6.2-astra", operation="check", codex_home=None):
        return subprocess.run(
            [sys.executable, "-I", "-B", "-", str(PACKAGE), str(self.binary), model,
             str(self.run), operation], input=self.script, text=True, timeout=30,
            env={"HOME": str(self.home), "PATH": os.defpath, "AI_LINK_PACKAGE_NAME": "fleet_marshal",
                 "CODEX_HOME": str(codex_home or self.home / ".codex")},
        ).returncode

    def calls(self):
        return len((self.home / "calls").read_text().splitlines())

    def test_positive_check_stops_before_pagination_limit(self):
        (self.home / "endless").touch()
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.calls(), 1)
        row, = json.loads((self.run / "model-catalog.json").read_text()).values()
        self.assertIsNone(row[2])  # No truncated snapshot.
        self.assertEqual(self.check("missing"), 2)

    def test_concurrent_then_sequential_checks(self):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(lambda _: self.check(), range(4))), [0] * 4)
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.calls(), 1)
        self.assertEqual(self.check("gpt-6-sol"), 0)
        self.assertEqual(self.check(codex_home=self.home / "elsewhere"), 0)
        config = self.home / ".codex/config.toml"
        config.parent.mkdir()
        config.touch()
        self.assertEqual(self.check(), 0)
        self.binary.write_text(self.binary.read_text() + "\n")
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.calls(), 5)

    def test_expiry_absence_retry_and_provider_invalidation(self):
        self.assertEqual(self.check(), 0)
        cache = self.run / "model-catalog.json"
        self.assertEqual(cache.stat().st_mode & 0o777, 0o600)
        data = json.loads(cache.read_text())
        for row in data.values():
            row[0] -= 61
        cache.write_text(json.dumps(data))
        self.models.write_text("")
        self.assertEqual(self.check(), 1)
        self.models.write_text("gpt-6.2-astra")
        self.assertEqual(self.check(), 0)
        self.models.write_text("")
        self.assertEqual(self.check(operation="invalidate"), 0)
        self.assertEqual(self.check(), 1)
        self.assertEqual(self.calls(), 4)

    def test_read_failure_can_retry_without_identity_change(self):
        fault = self.home / "rpc-error"
        fault.touch()
        self.assertEqual(self.check(), 2)
        self.assertEqual(self.calls(), 3)
        fault.unlink()
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.calls(), 4)
