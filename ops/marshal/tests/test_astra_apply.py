"""Astra can implement without upgrading previously read-only grants."""
import json
from hashlib import sha256
from unittest.mock import patch

from fleet_marshal.adapters.codex_pro import CodexProAdapter, expected_model
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.investigator import ASTRA_APPLY, ASTRA_INVESTIGATE, validate_profile
from fleet_marshal.remote_capability import execution_payload, expected_remote_request
from .harness import BASE_SHA, TempCase
from .test_astra_investigate import ALINK, ROOT, _load_script
from . import test_inherited_delegation as inherited
from . import test_spark_apply as spark


class AstraApplyTests(TempCase):
    make_root = inherited.InheritedAuthorityTests.make_root

    def child(self, engine, parent, **overrides):
        return inherited.InheritedAuthorityTests.child(self, engine, parent,
            provider_policy="wait", fallback_lanes=[], **overrides)

    def test_full_legacy_sol_root_can_choose_astra_but_scope_is_not_widened(self):
        engine = self.engine()
        root = self.make_root(engine)
        self.assertEqual(root.packet["delegation_authority"]["allowed_execution_profiles"], ["packet-review"])
        child = self.child(engine, root, mode="implement", execution_profile=ASTRA_APPLY)
        self.assertEqual(child.packet["execution_profile"], ASTRA_APPLY)
        with self.assertRaises(ForbiddenError):
            self.child(engine, root, index=2, mode="implement", execution_profile=ASTRA_APPLY, scope=["other"])

    def test_read_only_root_cannot_upgrade_even_through_packet_child(self):
        engine = self.engine()
        root = self.make_root(engine, target_agent="codex", target_host=CODEX_MAC, execution_profile=ASTRA_INVESTIGATE)
        with self.assertRaises(ForbiddenError):
            self.child(engine, root, mode="implement", execution_profile=ASTRA_APPLY)
        middle = self.child(engine, root, index=2, target_host=CODEX_MAC, target_agent="codex")
        with self.assertRaises(ForbiddenError):
            self.child(engine, middle, index=3, mode="implement", execution_profile=ASTRA_APPLY)

    def test_signed_write_operands_adapter_and_relay_agree_on_exact_model(self):
        engine = self.engine()
        task = spark.SparkApplyContractTests.spark(self, engine, execution_profile=ASTRA_APPLY)
        task.attempt = 1
        task.memory = {"policy": "clean", "status": "disabled", "provider": "none", "reason": "test"}
        payload = execution_payload(task, "codex")
        expected = expected_remote_request(task, engine.registry, "start")
        command = CodexProAdapter().start("demo", task.task_id, payload, attempt=1,
            payload_sha256=sha256(payload).hexdigest(), write=True, execution_profile=ASTRA_APPLY)
        self.assertEqual(command.argv[-2:], ("--write", ASTRA_APPLY))
        self.assertEqual(expected["operands"][-2:], ["--write", ASTRA_APPLY])
        self.assertEqual(expected_model(ASTRA_APPLY), "gpt-6-astra")
        remote = _load_script("astra_apply_remote", ROOT / "ops/marshal/bin/ai-link-remote")
        remote.validate("codex", "start", expected["operands"])
        inherited.load_agent_relay().registration("admit", endpoint_capability="signed.token", project="demo",
            task_id=task.task_id, attempt=1, payload_sha256=sha256(payload).hexdigest(),
            launch=payload, write=True, execution_profile=ASTRA_APPLY)
        with self.assertRaises(AiLinkError):
            validate_profile(ASTRA_INVESTIGATE, "implement")

    def test_friendly_aliases_bind_astra_without_reaching_live_authority(self):
        alink = _load_script("astra_apply_alink", ALINK)
        for prefix in (["codex-implement"], ["delegate", "codex"]):
            with self.subTest(prefix=prefix), patch.object(alink, "submit_shape", return_value=0) as submit:
                self.assertEqual(alink.main([*prefix, "--astra6", "apply fix", "--scope", "src"]), 0)
                self.assertIn(ASTRA_APPLY, submit.call_args.args[3])

    def test_mcp_exposes_both_roles_and_model_separates_dedupe(self):
        mcp = _load_script("astra_family_mcp", ROOT / "ops/marshal/bin/ai-link-family-mcp")
        binding = "task-11111111-1111-4111-8111-111111111111"
        for name, args, profile in (
            ("delegate_codex", {"implementation": "fix"}, ASTRA_APPLY),
            ("consult", {"target_agent": "codex", "question": "inspect"}, ASTRA_INVESTIGATE),
        ):
            self.assertIn(profile, mcp.TOOLS[name]["inputSchema"]["properties"]["execution_profile"]["enum"])
            with patch.object(mcp, "_task_id", return_value=binding), patch.object(mcp, "_client") as client:
                mcp._call_tool(name, {**args, "scope": ["src"]})
                regular = client.return_value.call.call_args.args[1]["intent"]["dedupe_key"]
                mcp._call_tool(name, {**args, "scope": ["src"], "execution_profile": profile})
                intent = client.return_value.call.call_args.args[1]["intent"]
                self.assertEqual(intent["execution_profile"], profile)
                self.assertNotEqual(intent["dedupe_key"], regular)

    def test_owner_alias_defaults_to_wait_without_overriding_explicit_policy(self):
        alink = _load_script("astra_owner_alink", ALINK)
        for explicit in ([], ["--provider-policy", "ask"]):
            with patch.object(alink, "build_owner_client", return_value=object()), \
                 patch.object(alink, "here", return_value=("demo", "local", ROOT)), \
                 patch.object(alink, "git", return_value=BASE_SHA), \
                 patch.object(alink, "load_registry"), \
                 patch.object(alink, "capture", return_value=json.dumps({
                     "task_id": "canary", "status": "queued", "lane": MAC_CODEX,
                 })) as capture:
                self.assertEqual(alink.main(["codex-implement", "--astra", "fix", "--scope", "src", "--yes", *explicit]), 0)
                args = capture.call_args.args[0]
                self.assertEqual(args.count("--provider-policy"), 1)
                self.assertEqual(args[args.index("--provider-policy") + 1], "ask" if explicit else "wait")

    def test_target_preflight_requires_astra_feature_and_correct_model(self):
        engine = self.engine()
        task = spark.SparkApplyContractTests.spark(self, engine, execution_profile=ASTRA_APPLY)
        receipt = spark.SparkApplyContractTests.receipt(self, engine, task, profile=ASTRA_APPLY, model="gpt-6-astra")
        receipt["features"] = {"exact_base_import": 1, "astra_apply": 1}
        engine._validate_target_receipt(task, receipt, 1, receipt["scope_sha256"])
        for bad in ({"model": "gpt-5.6-sol"}, {"features": {"exact_base_import": 1}}):
            with self.subTest(bad=bad), self.assertRaises(AiLinkError):
                engine._validate_target_receipt(task, {**receipt, **bad}, 1, receipt["scope_sha256"])
