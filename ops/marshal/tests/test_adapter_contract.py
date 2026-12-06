"""The reference endpoint passes the agent adapter contract kit."""

import contextlib
import fcntl
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from .adapter_contract import EndpointContract, sha

REFERENCE = Path(__file__).resolve().parents[1] / "examples" / "echo-agent-task"

VERIFIER = """#!/bin/sh
# Test stub: accepts exactly one capability and records what it was asked.
printf '%s\\n' "$*" >> "$(dirname "$0")/verifier.log"
[ "$4" = valid-capability ]
"""


class ReferenceEndpointContractTests(EndpointContract, unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self.endpoint = bin_dir / "echo-agent-task"
        shutil.copy(REFERENCE, self.endpoint)
        self.endpoint.chmod(0o755)
        verifier = bin_dir / "verify-capability"
        verifier.write_text(VERIFIER, encoding="utf-8")
        verifier.chmod(0o755)
        self.data = self.root / "data"

    def tearDown(self):
        self.temp.cleanup()

    def endpoint_argv(self):
        return [sys.executable, str(self.endpoint)]

    def endpoint_env(self):
        return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.root),
                "ECHO_AGENT_ROOT": str(self.data)}

    def verifier_calls(self):
        log = self.endpoint.with_name("verifier.log")
        return [line.split() for line in log.read_text().splitlines()] if log.exists() else []

    def simulate_crash(self, task, attempt, payload):
        directory = self.data / "tasks" / task / f"attempt-{attempt}"
        directory.mkdir(parents=True)
        (directory / "identity.json").write_text(json.dumps({"payload_sha256": payload}))
        (directory / "acceptance.json").write_text(json.dumps({
            "state": "accepted", "task_id": task, "attempt": int(attempt),
            "payload_sha256": payload, "acceptance_token": "t" * 64, "host": "test"}))
        (directory / "runner.lock").touch()  # nobody holds it: the runner is gone

    @contextlib.contextmanager
    def hold_busy(self):
        lock = self.data / "run" / "active.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def test_the_answer_reaches_the_agent_only_on_stdin(self):
        task = "task-11111111-2222-4333-8444-555555555555"
        packet = b"; rm -rf / $(id)\n"
        self.start(task, packet)
        result = self.verb("get", task, sha(packet)).json
        self.assertEqual(json.loads(result["stdout"]), {"answer": packet.decode()})


if __name__ == "__main__":
    unittest.main()
