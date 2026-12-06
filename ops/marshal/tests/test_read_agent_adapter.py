"""The shared read-agent adapter drives a contract endpoint."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.adapters.base import CommandOutcome, FakeExecutor  # noqa: E402
from fleet_marshal.adapters.grok import GrokAdapter  # noqa: E402
from fleet_marshal.adapters.read_agent import ReadAgentEndpointAdapter  # noqa: E402
from fleet_marshal.core_profile import CODEX_MAC, PROFILE  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.execution_routes import (  # noqa: E402
    INSTALLED_TRANSPORTS,
    READ_AGENT_PROTOCOL,
    TransportRecord,
)
from fleet_marshal.lanes import lane_for  # noqa: E402

REFERENCE = Path(__file__).resolve().parents[1] / "examples" / "echo-agent-task"
VERIFIER = "#!/bin/sh\n[ \"$4\" = valid-capability ]\n"
TASK = "task-11111111-2222-4333-8444-555555555555"


class ReferenceTransport:
    """Stands in for `ai-link-remote`: runs the reference endpoint locally with
    a capability, exactly as the pinned transport would over SSH."""

    def __init__(self, root: Path):
        bin_dir = root / "bin"
        bin_dir.mkdir()
        self.endpoint = bin_dir / "echo-agent-task"
        shutil.copy(REFERENCE, self.endpoint)
        verifier = bin_dir / "verify-capability"
        verifier.write_text(VERIFIER, encoding="utf-8")
        verifier.chmod(0o755)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(root),
                    "ECHO_AGENT_ROOT": str(root / "data")}
        self.calls = []

    def __call__(self, command):
        remote, agent, endpoint, verb, *operands = command.argv
        assert (remote, agent, endpoint) == ("ai-link-remote", "echo", "lab-echo-endpoint")
        self.calls.append(verb)
        args = [verb] if verb == "health" else [verb, "valid-capability", *operands]
        result = subprocess.run([sys.executable, str(self.endpoint), *args],
                                input=command.stdin or b"", capture_output=True,
                                env=self.env, timeout=60)
        return CommandOutcome(result.returncode, result.stdout, result.stderr)


class AdapterAgainstReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.transport = ReferenceTransport(Path(self.temp.name))
        self.executor = FakeExecutor(handler=self.transport)
        self.adapter = ReadAgentEndpointAdapter("echo", "lab-echo-endpoint")

    def tearDown(self):
        self.temp.cleanup()

    def run_step(self, command):
        return self.executor.run(command)

    def test_health_start_get_and_interpretation_follow_the_contract(self):
        health = self.run_step(self.adapter.remote_health())
        self.assertEqual(self.adapter.health_from_endpoint(health.stdout).classification, "ok")
        packet = b"What does this function return?\n"
        digest = hashlib.sha256(packet).hexdigest()
        meta = json.loads(self.run_step(
            self.adapter.start(TASK, packet, attempt=1, payload_sha256=digest)).stdout)
        result = json.loads(self.run_step(self.adapter.fetch(TASK, 1, digest)).stdout)
        self.adapter.verify_endpoint_identity(result["meta"], task_id=TASK, attempt=1,
                                              payload_sha256=digest)
        self.assertEqual(result["meta"], meta)
        condition, structured = self.adapter.interpret(
            meta["exit_code"], result["stdout"].encode(), result["stderr"].encode())
        self.assertEqual(condition.classification, "ok")
        self.assertEqual(structured, {"text": packet.decode()})
        status = json.loads(self.run_step(self.adapter.remote_status(TASK, 1, digest)).stdout)
        self.assertEqual(status["state"], "done")
        cleaned = json.loads(self.run_step(self.adapter.cleanup(TASK, 1, digest)).stdout)
        self.assertEqual(cleaned["state"], "cleaned")
        self.assertEqual(self.transport.calls, ["health", "start", "get", "status", "cleanup"])

    def test_a_result_from_another_attempt_is_refused(self):
        packet = b"question\n"
        digest = hashlib.sha256(packet).hexdigest()
        meta = json.loads(self.run_step(
            self.adapter.start(TASK, packet, attempt=1, payload_sha256=digest)).stdout)
        with self.assertRaisesRegex(AiLinkError, "different attempt"):
            self.adapter.verify_endpoint_identity(meta, task_id=TASK, attempt=2,
                                                  payload_sha256=digest)

    def test_not_ready_and_unanswered_runs_are_provider_failures(self):
        not_ready = json.dumps({"protocol_version": 1, "ready": False, "reason": "not logged in"})
        condition = self.adapter.health_from_endpoint(not_ready.encode())
        self.assertEqual((condition.classification, condition.matched),
                         ("provider_failure", "not logged in"))
        for exit_code, stdout in ((1, b'{"answer": "x"}'), (0, b'{"answer": "  "}'), (0, b"plain")):
            with self.subTest(exit_code=exit_code, stdout=stdout):
                condition, structured = self.adapter.interpret(exit_code, stdout, b"")
                self.assertEqual(condition.classification, "provider_failure")
                self.assertIsNone(structured)


class EngineSelectionTests(TempCase):
    """The engine picks the adapter from the transport's protocol, not the agent."""

    def test_a_read_endpoint_lane_gets_the_shared_adapter(self):
        record = TransportRecord("lab-echo-endpoint", "echo", "ssh", "lab", "-",
                                 protocol=READ_AGENT_PROTOCOL)
        engine = self.engine()
        with patch.dict(INSTALLED_TRANSPORTS, {"lab-echo-endpoint": record}), \
                patch.object(type(engine.topology), "lane_endpoints",
                             lambda _self, lane: frozenset({"lab-echo-endpoint"})):
            self.assertTrue(engine._remote_read_endpoint("lab-echo"))
            adapter = engine._read_agent_adapter("lab-echo")
        self.assertIs(type(adapter), ReadAgentEndpointAdapter)
        self.assertEqual((adapter.agent, adapter.target), ("echo", "lab-echo-endpoint"))

    def test_two_endpoints_in_one_lane_are_a_plain_refusal(self):
        records = {name: TransportRecord(name, "echo", "ssh", "lab", "-",
                                         protocol=READ_AGENT_PROTOCOL)
                   for name in ("lab-echo-a", "lab-echo-b")}
        engine = self.engine()
        with patch.dict(INSTALLED_TRANSPORTS, records), \
                patch.object(type(engine.topology), "lane_endpoints",
                             lambda _self, lane: frozenset(records)):
            with self.assertRaisesRegex(AiLinkError, "reaches 2 read-agent endpoints"):
                engine._read_agent_adapter("lab-echo")

    def test_grok_keeps_its_own_answer_reading(self):
        lane = lane_for("grok", CODEX_MAC)
        if not any(entry["name"] == lane for entry in PROFILE.lanes):
            self.skipTest("profile has no Grok lane on the macOS node")
        engine = self.engine()
        self.assertTrue(engine._remote_read_endpoint(lane))
        self.assertIsInstance(engine._read_agent_adapter(lane), GrokAdapter)

    def test_every_other_installed_transport_is_not_a_read_endpoint(self):
        engine = self.engine()
        others = [name for name, record in INSTALLED_TRANSPORTS.items()
                  if record.protocol != READ_AGENT_PROTOCOL]
        self.assertTrue(others)
        for endpoint in others:
            with self.subTest(endpoint=endpoint), \
                    patch.object(type(engine.topology), "lane_endpoints",
                                 lambda _self, lane, endpoint=endpoint: frozenset({endpoint})):
                self.assertFalse(engine._remote_read_endpoint("some-lane"))
                with self.assertRaisesRegex(AiLinkError, "not served by one read-agent endpoint"):
                    engine._read_agent_adapter("some-lane")


if __name__ == "__main__":
    unittest.main()
