"""Read-agent capabilities bind the installed endpoint and the adapter's exact argv."""

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.adapters.read_agent import ReadAgentEndpointAdapter
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import (
    INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS, READ_AGENT_PROTOCOL, TransportRecord,
)
from fleet_marshal.memory import MemoryResult
from fleet_marshal.prompts import build_envelope
from fleet_marshal.remote_capability import _node_profile_claims, expected_remote_request, validate_mint_request
from fleet_marshal.util import hash_object, sha256


class ReadAgentCapabilityTests(TempCase):
    def setUp(self):
        super().setUp()
        engine = self.engine()
        self.registry = engine.registry
        self.record = TransportRecord("lab-echo-endpoint", "echo", "ssh", "node-17",
                                      "ai-link-lab-transport", served=True,
                                      protocol=READ_AGENT_PROTOCOL)
        base = self.submit(engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
                           source_host=CODEX_MAC, memory_policy="clean").task
        self.codex = base
        packet = {**base.packet, "lane": "lab-echo", "target_host": "lab", "target_agent": "echo"}
        self.state = replace(base, packet=packet, packet_sha256=hash_object(packet),
                             route_binding={"endpoint": self.record.endpoint, "lane": "lab-echo",
                                            "target_agent": "echo"})
        installed = patch.dict(INSTALLED_TRANSPORTS, {self.record.endpoint: self.record})
        installed.start()
        self.addCleanup(installed.stop)

    def test_authority_and_adapter_agree_for_preflight_start_and_get(self):
        state = self.state
        packet = state.packet
        adapter = ReadAgentEndpointAdapter("echo", self.record.endpoint)
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        state.memory = {"policy": memory.policy, "status": memory.status,
                        "provider": memory.provider, "reason": memory.reason}
        envelope = build_envelope(packet, memory, state.packet_sha256, 1)
        digest = sha256(envelope)
        for command in (
            adapter.preflight_submission(state.task_id, 1, state.packet_sha256, packet["base_sha"],
                                         state.mode, hash_object(packet["scope"]), packet["repo_identity"]),
            adapter.start(state.task_id, envelope, attempt=1, payload_sha256=digest),
            adapter.fetch(state.task_id, 1, digest),
        ):
            _, provider, endpoint, verb, *operands = command.argv
            with self.subTest(verb=verb):
                if verb != "preflight":
                    state.status, state.attempt = "running", 1
                    state.session = {"adapter": adapter.name, "session_id": state.task_id}
                request = dict(provider=provider, host="node-17", endpoint=endpoint, verb=verb,
                               task_id=state.task_id, attempt=1, operands=operands,
                               payload_sha256=sha256(command.stdin or b""))
                expected = expected_remote_request(state, self.registry, verb)
                self.assertEqual(request, {key: expected[key] for key in request})
                claims = validate_mint_request(request, state, self.registry)
                self.assertEqual(claims["operands_sha256"], hash_object(operands))
                if verb == "get":
                    state.session["adapter"] = "grok"
                    with self.assertRaisesRegex(AiLinkError, "ledger endpoint binding"):
                        validate_mint_request(request, state, self.registry)

    def test_unserved_or_non_protocol_transports_are_refused(self):
        for changes in ({"served": False}, {"protocol": ""}):
            with self.subTest(changes=changes), patch.dict(
                INSTALLED_TRANSPORTS, {self.record.endpoint: replace(self.record, **changes)}
            ), self.assertRaises(AiLinkError):
                expected_remote_request(self.state, self.registry, "preflight")

    def test_codex_verbs_are_refused_on_a_read_endpoint(self):
        with self.assertRaisesRegex(AiLinkError, "does not mint"):
            expected_remote_request(self.state, self.registry, "prepare")

    def test_writing_task_is_refused(self):
        self.state.packet["mode"] = "implement"
        with self.assertRaisesRegex(AiLinkError, "writing task"):
            expected_remote_request(self.state, self.registry, "preflight")

    def test_default_linux_start_claim_bytes_match_pre_profile_authority(self):
        task_id = "task-11111111-1111-4111-8111-111111111111"
        request = dict(provider="codex", host="lab", endpoint="lab-ssh", verb="start",
                       task_id=task_id, attempt=1, operands=["project", task_id, "1", "b" * 64],
                       payload_sha256="b" * 64)
        expected = dict(**request, packet_sha256="a" * 64, lease_id="fixture-lease",
                        lease_owner="fixture-scheduler",
                        binding={"endpoint": "lab-ssh", "lane": "lab-codex", "profile": "codex-linux"})
        state = SimpleNamespace(packet={}, task_id=task_id, status="running",
                                session={"adapter": "heavy-codex", "session_id": task_id},
                                target_preflight={"receipt": {"features": {"node_execution_profile": 1}}})
        # Freeze the request operands and lease. Hash the complete canonical
        # signing input against the same fixture minted by b5151b1394.
        with patch("fleet_marshal.remote_capability.expected_remote_request", return_value=expected):
            claims = validate_mint_request(request, state, self.registry)
        self.assertEqual(hash_object(claims), "9d1e9adcf49c752e9a589cbc66f54e28a2f0faeea647b9f595f05dc440241818")

    def test_start_claims_bind_only_negotiated_and_approved_settings(self):
        record = TransportRecord("lab-ssh", "codex", "ssh", "lab", "gate", profiles=("codex-linux",))
        expected = {"endpoint": "lab-ssh", "provider": "codex", "host": "lab"}
        state = self.codex
        with patch.dict(INSTALLED_TRANSPORTS, {record.endpoint: record}):
            self.assertEqual(_node_profile_claims(expected, state, "start"), {})
            profile = {"node_execution_profile": "restricted", "node_execution_profile_sha256": "e" * 64}
            state.packet.update(profile)
            self.assertEqual(_node_profile_claims(expected, state, "preflight"), profile)
            with self.assertRaisesRegex(AiLinkError, "matching.*preflight"):
                _node_profile_claims(expected, state, "start")
            receipt = {"features": {"node_execution_profile": 1}, **profile}
            state.target_preflight = {"attempt": state.attempt, "ok": True, "target_host": "lab",
                                      "packet_sha256": state.packet_sha256, "receipt": receipt}
            self.assertEqual(_node_profile_claims(expected, state, "start"), profile)
            receipt["node_execution_profile_sha256"] = "0" * 64
            with self.assertRaisesRegex(AiLinkError, "differs"):
                _node_profile_claims(expected, state, "start")
            for key in profile:
                state.packet.pop(key)
            self.assertEqual(_node_profile_claims(expected, state, "start"), {})

    def test_codex_preflight_retains_project_operand_and_legacy_route(self):
        state = self.codex
        result = expected_remote_request(state, self.registry, "preflight")
        self.assertEqual((result["provider"], result["host"], result["endpoint"]),
                         ("codex", CODEX_MAC, LEGACY_ENDPOINTS[MAC_CODEX]))
        self.assertEqual(result["operands"], [
            self.pro_checkout.name, state.task_id, "1", state.packet_sha256,
            state.packet["base_sha"], state.mode, hash_object(state.packet["scope"]),
            state.packet["repo_identity"],
        ])
