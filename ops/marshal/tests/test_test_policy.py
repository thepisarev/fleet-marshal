"""Compatibility at packet, journal and signed-launch boundaries."""

from __future__ import annotations

import datetime as dt
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal import events, remote_capability
from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, private_profile_installed
from fleet_marshal.delegation import LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.events import packet_sha256, validate_packet
from fleet_marshal.kz_capability import recorded_memory
from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.prompts import DELIMITER, build_answer_delivery, build_envelope
from fleet_marshal.state import project
from fleet_marshal.util import hash_object, sha256

from .harness import TempCase


TASK_ID = "task-11111111-1111-4111-8111-111111111111"
CREATED_AT = "2026-12-02T12:00:00Z"
PROFILE = "sol62-apply-v1"
POLICY = "targeted-v1"
MARKER = b"ai-link test policy: targeted-v1"

# Digests that include an installation's own names live with its private
# extension.
LEGACY_PINS = Path(__file__).resolve().parents[1] / "install" / "private" / "legacy-pins.json"


def legacy_identities_pin(profile):
    data = json.loads(LEGACY_PINS.read_text(encoding="utf-8"))
    return tuple(data["test_policy_legacy_identities"][profile])


LEGACY_ANSWER = (
    "f012ad4f7e5b8847b6f0c4aa8d55109f4932ff5cdd78a28148a44b27848ccf39",
    "cd4015d9f05f2a0a10f2ac83aa811f185f4876066fc57e0cbc7acb236ec00f63",
)


class TestPolicyTests(TempCase):
    def setUp(self):
        super().setUp()
        self.runner = self.engine(clock=lambda: dt.datetime.fromisoformat(CREATED_AT))

    def submit_to_mac(self, **overrides):
        options = {
            "target_agent": "codex",
            "target_host": CODEX_MAC,
            "source_host": CODEX_MAC,
            "provider_policy": "wait",
            "scope": ["src"],
            "memory_policy": "clean",
        }
        options.update(overrides)
        return self.submit(self.runner, **options).task

    def fixed_legacy_state(self, profile):
        with patch("fleet_marshal.engine.now_iso", return_value=CREATED_AT):
            state = self.submit_to_mac(
                task_id=TASK_ID, execution_profile=profile,
                worktree_root=Path("/nonexistent/worktrees"),
            )
        state.packet["binding_facts"]["repo_path"] = "/checkout/demo"
        state.packet_sha256 = packet_sha256(state.packet)
        state.attempt = 1
        state.memory = dict(policy="clean", status="disabled", provider="none", reason="fixture")
        state.status = "running"
        state.session = {"adapter": "heavy-codex", "session_id": state.task_id}
        return state

    def legacy_identities(self, profile):
        state = self.fixed_legacy_state(profile)
        # A newly deployed endpoint advertised profiles during preflight. Its
        # rollback must leave the next default start byte-identical to the pin.
        state.target_preflight = {"receipt": {"features": {"node_execution_profile": 1}}}
        envelope = build_envelope(state.packet, recorded_memory(state), state.packet_sha256)
        request = remote_capability.expected_remote_request(state, self.runner.registry, "start")
        launch = remote_capability.execution_payload(state, "codex")
        self.assertEqual(envelope, launch)
        claims = remote_capability.validate_mint_request(
            {key: request[key] for key in ("provider", "host", "endpoint", "verb", "task_id",
                                         "attempt", "operands", "payload_sha256")},
            state, self.runner.registry,
        )
        delivery_id = hash_object({
            "task_id": state.task_id, "attempt": state.attempt, "session_id": state.task_id,
            "payload_sha256": sha256(launch),
        })
        plan_sha256 = CodexProAdapter.acceptance_plan_sha256(
            project=request["operands"][0], task_id=state.task_id, attempt=1,
            payload_sha256=sha256(launch), mode="write", execution_binding=request["binding"],
            execution_profile=profile,
        )
        state.prompt_accepted = True
        state.prompt_acceptance = {"delivery_id": delivery_id}
        # A result for the same attempt does not advance the launch generation.
        state.results = {"question-result": {"attempt": 1}}
        self.assertEqual(remote_capability.execution_payload(state, "codex"), launch)
        self.assertNotIn("test_policy", state.packet)
        self.assertNotIn("test_policy", claims)
        return state.packet_sha256, sha256(envelope), delivery_id, plan_sha256, hash_object(claims)

    @unittest.skipUnless(private_profile_installed() and LEGACY_PINS.is_file(),
                         "requires the original installation profile")
    def test_legacy_launch_bytes_and_signing_inputs_match_the_base(self):
        self.assertEqual(self.legacy_identities("packet-review"), legacy_identities_pin("packet-review"))
        # A separate ledger avoids colliding with the fixed task ID.
        self.runner = self.engine(executor_id="second")
        self.runner.ledger = Ledger(Store(self.root / "second-state"))
        self.assertEqual(self.legacy_identities(PROFILE), legacy_identities_pin(PROFILE))

    def test_owner_answer_delivery_matches_the_base(self):
        delivery_id, payload = build_answer_delivery(TASK_ID, 2, [
            {"question_id": "q-fixture", "kind": "clarification", "text": "Which file?",
             "answer": "src/report.ts"},
        ])
        self.assertEqual((delivery_id, sha256(payload)), LEGACY_ANSWER)

    def test_new_reader_replays_mixed_journal_old_reader_rejects_new_record(self):
        legacy = self.submit_to_mac()
        targeted = self.submit_to_mac(test_policy=POLICY)
        records = self.runner.ledger.read_verified()
        journal = self.state_dir / "ledger.jsonl"
        before = journal.read_bytes()
        replayed = project(records)
        for state in (legacy, targeted):
            recovered = replayed[state.task_id]
            self.assertEqual(recovered.packet, state.packet)
            self.assertEqual(recovered.packet_sha256, state.packet_sha256)
        self.assertEqual(journal.read_bytes(), before)
        with patch.object(events, "PACKET_FIELDS", events.PACKET_FIELDS - {"test_policy"}):
            validate_packet(legacy.packet)
            with self.assertRaisesRegex(AiLinkError, "unexpected: test_policy"):
                self.runner.ledger.read_verified()
        for invalid in (None, "", "targeted-v2"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(AiLinkError, "test_policy"):
                validate_packet({**targeted.packet, "test_policy": invalid})
        with self.assertRaisesRegex(
            AiLinkError, rf"test_policy requires the {re.escape(MAC_CODEX)} lane without fallback"
        ):
            validate_packet({**targeted.packet, "fallback_lanes": [LINUX_CODEX]})

    def test_ineligible_modes_profiles_routes_and_fallbacks(self):
        for options in (
            {"mode": "ask"}, {"mode": "review"}, {"mode": "build"},
            {"execution_profile": "spark-apply-v1"},
            {"target_agent": "claude", "target_host": COORDINATOR},
            {"fallback_lanes": [LINUX_CODEX]},
        ):
            with self.subTest(options=options), self.assertRaisesRegex(AiLinkError, "test_policy|targeted-v1"):
                self.submit_to_mac(test_policy=POLICY, **options)

    def test_legacy_endpoint_preflight_refuses_targeted_before_launch(self):
        task = self.submit_to_mac(test_policy=POLICY)
        self.target_preflight(self.runner, task)  # Legacy fixture advertises no policy support.
        stopped = self.runner.task(task.task_id)
        self.assertEqual(stopped.status, "failed")
        self.assertIn("does not advertise targeted-v1", stopped.failure["reason"])
        self.assertIsNone(stopped.session)
        self.assertEqual(stopped.attempt, 0)

    def test_targeted_start_binds_sender_payload_and_policy_on_each_attempt(self):
        task = self.submit_to_mac(test_policy=POLICY, execution_profile=PROFILE)
        task.status = "running"
        task.memory = dict(policy="clean", status="disabled", provider="none", reason="fixture")
        task.session = {"adapter": "heavy-codex", "session_id": task.task_id}
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                task.attempt = attempt
                task.results = ({"prior": {"attempt": 1}} if attempt == 2 else {})
                packet = build_envelope(
                    task.packet, recorded_memory(task), task.packet_sha256, attempt,
                )
                header, _, task_text = packet.partition(DELIMITER.encode())
                self.assertIn(MARKER, header)
                self.assertIn(b"smallest set of tests and builds", header)
                self.assertNotIn(MARKER, task_text)
                request = remote_capability.expected_remote_request(task, self.runner.registry, "start")
                wire = {key: request[key] for key in ("provider", "host", "endpoint", "verb", "task_id",
                                                     "attempt", "operands", "payload_sha256")}
                command = CodexProAdapter().start(
                    request["operands"][0], task.task_id, packet, attempt=attempt,
                    payload_sha256=request["payload_sha256"], write=True,
                    execution_profile=PROFILE, test_policy=POLICY,
                )
                self.assertEqual(list(command.argv[4:]), request["operands"])
                self.assertEqual(command.stdin, packet)
                self.assertEqual(sha256(command.stdin), request["payload_sha256"])
                task.target_preflight = {
                    "ok": True, "attempt": attempt - 1, "packet_sha256": task.packet_sha256,
                    "target_host": CODEX_MAC, "receipt": {"features": {"targeted_test_policy": 1}},
                }
                with self.assertRaisesRegex(AiLinkError, "compatible endpoint preflight"):
                    remote_capability.validate_mint_request(wire, task, self.runner.registry)
                task.target_preflight["attempt"] = attempt
                claims = remote_capability.validate_mint_request(wire, task, self.runner.registry)
                self.assertEqual(claims["test_policy"], POLICY)
                self.assertEqual(claims["payload_sha256"], sha256(packet))
                signed_shape = {**claims, "jti": "3" * 64, "issued_at": 1, "expires_at": 901}
                remote_capability.validate_claim_shape(signed_shape)
                with patch.object(remote_capability, "OPTIONAL_CLAIM_KEYS",
                                  remote_capability.OPTIONAL_CLAIM_KEYS - {"test_policy"}):
                    with self.assertRaisesRegex(AiLinkError, "malformed remote capability claims"):
                        remote_capability.validate_claim_shape(signed_shape)
