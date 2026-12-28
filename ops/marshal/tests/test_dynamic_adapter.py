"""The packet, signed argv and receipts agree on the same exact catalog ID."""

import json
import os
import runpy
from unittest.mock import MagicMock, patch

from fleet_marshal.adapters.codex_pro import CodexProAdapter, astra_feature
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.errors import AiLinkError
from fleet_marshal.remote_capability import (
    execution_payload, expected_remote_request, mint, validate_mint_request, verify,
)
from fleet_marshal.util import hash_object, sha256

from .harness import BASE_SHA, PACKAGE_ROOT, TempCase
from .test_endpoints import signing_material
from .test_inherited_delegation import load_agent_relay, load_mac_agent_relayd
from .test_spark_apply import mint_request


READ = "codex-investigate-v1"
WRITE = "codex-apply-v1"
MODEL = "gpt-6.10-nova"
OTHER = "gpt-6.11-astra"
TASK = "task-11111111-1111-4111-8111-111111111111"


class DynamicAdapterTests(TempCase):
    def test_preflight_and_start_sign_exact_model(self):
        engine = self.engine()
        adapter = CodexProAdapter()
        key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        validate = runpy.run_path(str(PACKAGE_ROOT / "bin/ai-link-remote"))["validate"]
        for mode, profile in (("review", READ), ("implement", WRITE)):
            with patch.dict(os.environ, {"AI_LINK_DYNAMIC_MODELS": "1"}), patch(
                "fleet_marshal.engine.catalog_snapshot", return_value=[MODEL]
            ):
                state = engine.prepare(
                    repo="demo", mode=mode, source_host=CODEX_MAC, target_host=CODEX_MAC, target_agent="codex",
                    base_sha=BASE_SHA, prompt="Inspect the comparator.", scope=["src"],
                    memory_policy="clean", provider_policy="wait", fallback_lanes=[],
                    worktree_root=self.worktree_root, execution_profile=profile, model=MODEL,
                ).task
            project = engine.remote_project(state)
            preflight = adapter.preflight_submission(
                project, state.task_id, 1, state.packet_sha256, BASE_SHA, mode,
                hash_object(state.packet["scope"]), state.packet["repo_identity"], profile, MODEL,
            )
            for verb in ("preflight", "start"):
                command = preflight
                if verb == "start":
                    state.attempt = 1
                    state.status = "running"
                    state.session = {"adapter": "heavy-codex", "session_id": state.task_id}
                    state.memory = dict(policy="clean", status="disabled", provider="none", reason="test")
                    payload = execution_payload(state, "codex")
                    command = adapter.start(
                        project, state.task_id, payload, attempt=1, payload_sha256=sha256(payload),
                        write=mode == "implement", base_sha=BASE_SHA, execution_profile=profile, model=MODEL,
                    )
                request = mint_request(expected_remote_request(state, engine.registry, verb))
                operands = request["operands"]
                self.assertEqual(list(command.argv[4:]), operands)
                self.assertEqual(operands[-2:], [profile, MODEL])
                validate("codex", verb, operands)
                claims = validate_mint_request(request, state, engine.registry)
                token = mint(claims, key)
                fields = dict(provider="codex", host=CODEX_MAC, verb=verb, payload_sha256=request["payload_sha256"])
                verify(token, allowed, operands=operands, **fields)
                changed = [*operands[:-1], OTHER]
                with self.assertRaisesRegex(AiLinkError, "operands_sha256"):
                    verify(token, allowed, operands=changed, **fields)
                with self.assertRaisesRegex(AiLinkError, "operands"):
                    validate_mint_request({**request, "operands": changed}, state, engine.registry)

    def test_profile_model_pairs_are_closed(self):
        validate = runpy.run_path(str(PACKAGE_ROOT / "bin/ai-link-remote"))["validate"]
        base = ["demo", TASK, "1", "a" * 64, "--write"]
        for tail in ([WRITE], [READ, MODEL], ["sol62-apply-v1", MODEL], [WRITE, "--flag"],
                     [WRITE, "bad id"], [WRITE, "x" * 129], [WRITE, "gpt-5.3-codex-spark"]):
            with self.subTest(tail=tail), self.assertRaises(SystemExit):
                validate("codex", "start", base + tail)

    def test_receipts_bind_model_and_astra_gate_tracks_family(self):
        self.assertEqual(astra_feature(READ, OTHER), "astra_investigate")
        self.assertEqual(astra_feature(WRITE, OTHER), "astra_apply")
        for model in ("gpt-7-astra-pro", "gpt-6.4-astra-mini", "gpt-7-fast-astra"):
            self.assertEqual(astra_feature(READ, model), "astra_investigate")
            self.assertEqual(astra_feature(WRITE, model), "astra_apply")
        for model in (MODEL, "gpt-7-astral", "gpt-7-nonastra"):
            self.assertIsNone(astra_feature(WRITE, model))
        adapter = CodexProAdapter()
        fields = dict(task_id=TASK, attempt=1, payload_sha256="a" * 64,
                      execution_profile=WRITE, model=MODEL)
        meta = dict(**fields, acceptance_token="b" * 64)
        adapter.verify_endpoint_identity(meta, **fields)
        for wrong in (None, OTHER):
            with self.assertRaisesRegex(AiLinkError, "model"):
                adapter.verify_endpoint_identity({**meta, "model": wrong}, **fields)
        plan = dict(**fields, project="demo", mode="write", execution_binding={})
        self.assertNotEqual(adapter.acceptance_plan_sha256(**plan),
                            adapter.acceptance_plan_sha256(**{**plan, "model": OTHER}))

    def test_relay_reconstructs_model_for_signature_check(self):
        client = load_agent_relay()
        daemon = load_mac_agent_relayd()
        relay = daemon.Relay(daemon.RelayConfig(
            gateway_command=(), endpoint_verifier=self.root / "verify",
            endpoint_tasks_root=self.root, endpoint_uid=2001, manual_uid=2001,
            host_id="fixture", family_principal="codex@fixture",
        ), MagicMock())
        raw = client.registration(
            "release", endpoint_capability="signed.token", project="demo", task_id=TASK,
            attempt=1, payload_sha256="a" * 64, write=False, read_only_base=BASE_SHA,
            execution_profile=READ, model=MODEL,
        )
        self.assertEqual(json.loads(raw)["model"], MODEL)
        with patch.object(daemon.subprocess, "Popen") as invoked, patch.object(relay, "release"):
            invoked.return_value.__enter__.return_value.wait.return_value = 0
            relay.register(raw, peer_pid=1, peer_uid=2001, peer_audit_session_id=1)
        self.assertEqual(invoked.call_args.args[0][-4:], ["--read-only-base", BASE_SHA, READ, MODEL])
