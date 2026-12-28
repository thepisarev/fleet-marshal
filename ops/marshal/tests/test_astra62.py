"""Astra generations keep exact receipts, catalog gates and launch auditing."""
import json
import os
import shlex
import subprocess
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters.codex_pro import CodexProAdapter, expected_model
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.engine import _result_model
from fleet_marshal.errors import AiLinkError
from .harness import TempCase
from . import test_astra_investigate as legacy
from . import test_spark_apply as spark


ASTRA_PROFILES = {
    "astra-investigate-v1": "gpt-6-astra", "astra-apply-v1": "gpt-6-astra",
    "astra62-investigate-v1": "gpt-6.2-astra", "astra62-apply-v1": "gpt-6.2-astra",
    "astra63-investigate-v1": "gpt-6.3-astra", "astra63-apply-v1": "gpt-6.3-astra",
}


class Astra62ReceiptTests(TempCase):
    def test_adapter_requires_exact_generation_in_receipt(self):
        adapter = CodexProAdapter()
        task_id = "task-12345678-1234-4123-8123-123456789abc"
        payload = "a" * 64
        for profile, model in ASTRA_PROFILES.items():
            with self.subTest(profile=profile):
                self.assertEqual(expected_model(profile), model)
                receipt = {"task_id": task_id, "attempt": 1, "payload_sha256": payload,
                           "acceptance_token": "b" * 64, "execution_profile": profile, "model": model}
                kwargs = dict(task_id=task_id, attempt=1, payload_sha256=payload, execution_profile=profile)
                self.assertEqual(adapter.verify_endpoint_identity(receipt, **kwargs)["model"], model)
                for wrong in (None, "gpt-5.6-sol", *(set(ASTRA_PROFILES.values()) - {model})):
                    with self.subTest(wrong=wrong), self.assertRaises(AiLinkError):
                        adapter.verify_endpoint_identity({**receipt, "model": wrong}, **kwargs)
                state = SimpleNamespace(target_preflight=None, results={}, packet={"execution_profile": profile})
                self.assertEqual(_result_model(state), model)

    def test_engine_requires_astra_feature_and_exact_generation(self):
        engine = self.engine()
        for profile, model in ASTRA_PROFILES.items():
            mode = "implement" if "apply" in profile else "review"
            with self.subTest(profile=profile):
                task = spark.SparkApplyContractTests.spark(self, engine, execution_profile=profile, mode=mode, source_host=CODEX_MAC)
                receipt = spark.SparkApplyContractTests.receipt(self, engine, task, profile=profile, model=model)
                feature = "astra_apply" if mode == "implement" else "astra_investigate"
                receipt["features"] = {"exact_base_import": 1, "model_selection": 1, feature: 1}
                engine._validate_target_receipt(task, receipt, 1, receipt["scope_sha256"])
                for wrong in (None, *(set(ASTRA_PROFILES.values()) - {model})):
                    with self.subTest(wrong=wrong), self.assertRaises(AiLinkError):
                        engine._validate_target_receipt(task, {**receipt, "model": wrong}, 1, receipt["scope_sha256"])
                with self.assertRaises(AiLinkError):
                    engine._validate_target_receipt(task, {**receipt, "features": {"exact_base_import": 1, "model_selection": 1}}, 1, receipt["scope_sha256"])

    def test_owner_labels_distinguish_generations(self):
        views = legacy._load_script("astra62_views", legacy.ROOT / "ops/marshal/telegram-owner/fleet_marshal_telegram_owner/views.py")
        models = (
            ("gpt-6.3-astra", "Astra 6.3"),
            ("gpt-6.2-astra", "Astra 6.2"),
            ("gpt-6.2-sol", "Sol 6.2"),
            ("gpt-6-astra", "Astra"),
        )
        with patch.dict(os.environ, {"BOT_LANG": "ru"}):
            for host in ("pro", "mac-node"):
                for model, name in models:
                    for fields in ({"model": model}, {"target_preflight": {"receipt": {"model": model}}}):
                        with self.subTest(host=host, model=model, fields=fields):
                            task = {"target": f"codex@{host}", **fields}
                            self.assertEqual(views.executor_label(task), f"{name} на {host}")

    def test_all_astra_generations_record_launch_admission(self):
        # Execute the shipped admission block with a fake helper, not a substring assertion.
        body = legacy.ENDPOINT.read_text()
        block = body.split('    # Record the launch for diagnostics; there is no model-specific quota.\n', 1)[1].split('    if [[ "$endpoint_platform" == darwin ]]; then', 1)[0]
        helper = self.root / "admission"
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ADMISSION_LOG"\n')
        helper.chmod(0o755)
        log = self.root / "admission.log"
        admitted = {**ASTRA_PROFILES, "codex-apply-v1": "gpt-7.10-astra"}
        cases = [(profile, model, True) for profile, model in admitted.items()]
        cases.extend([
            ("codex-apply-v1", "gpt-7-astra-pro", True),
            ("codex-investigate-v1", "gpt-6.4-astra-mini", True),
            ("codex-apply-v1", "gpt-7-astral", False),
            ("sol62-apply-v1", "gpt-6.2-sol", False),
        ])
        for profile, model, expected in cases:
            if log.exists():
                log.unlink()
            script = f"""
model={model}
astra_model=gpt-6-astra
astra62_model=gpt-6.2-astra
astra63_model=gpt-6.3-astra
astra_root={shlex.quote(str(self.root))}
astra_admission={shlex.quote(str(helper))}
execution_profile={profile}
payload_sha={"b" * 64}
admit_fail() {{ exit 99; }}
""" + block
            result = subprocess.run(["bash", "-eu", "-c", script], env={**os.environ, "ADMISSION_LOG": str(log)}, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.exists(), expected, model)
            if log.exists():
                self.assertEqual(log.read_text().splitlines(), ["ai-link-codex-task", "b" * 64])


class LiveCatalogEndpoint(spark.SparkEndpointPreflightTests):
    test_missing_catalog_refuses_spark_while_regular_preflight_continues = None
    test_catalog_enables_only_the_fixed_mapping_and_raw_slug_is_rejected = None
    preflight = legacy.AstraEndpointPreflightTests.preflight

    def setUp(self):
        spark.SparkEndpointPreflightTests.setUp(self)
        binary = self.home / ".local/bin/codex"
        binary.write_text('''#!/usr/bin/python3
import json, pathlib, sys
if "--version" in sys.argv:
    print("codex-cli fixture")
    raise SystemExit
if "app-server" not in sys.argv:
    (pathlib.Path.home()/"inference-started").touch()
    raise SystemExit(99)
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    result = {}
    if request["method"] == "model/list":
        models = json.loads((pathlib.Path.home()/"live-models.json").read_text())
        result = {"data": [{"model": m} for m in models], "nextCursor": None}
    elif request["method"] != "initialize":
        (pathlib.Path.home()/"inference-started").touch()
        raise SystemExit(99)
    print(json.dumps({"id": request["id"], "result": result}), flush=True)
''')
        (self.home / "live-models.json").write_text("[]")


class Astra62EndpointTests(LiveCatalogEndpoint):
    def test_astra62_catalog_is_from_executable_not_shared_cache(self):
        for suffix, mode, feature in (("investigate", "review", "astra_investigate"), ("apply", "implement", "astra_apply")):
            profile = f"astra62-{suffix}-v1"
            with self.subTest(profile=profile):
                (self.home / "live-models.json").write_text('["gpt-6.2-astra"]')
                result, receipt = self.preflight(profile, mode=mode, catalog=["gpt-6-astra"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(receipt["ok"], receipt)
                self.assertEqual(receipt["model"], "gpt-6.2-astra")
                self.assertEqual(receipt["features"][feature], 1)
                # Install a different executable with the older model catalog.
                binary = self.home / ".local/bin/codex"
                with binary.open("a") as stream:
                    stream.write("\n# older catalog\n")
                (self.home / "live-models.json").write_text('["gpt-6-astra"]')
                result, receipt = self.preflight(profile, mode=mode, catalog=["gpt-6.2-astra"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(receipt["ok"])
                self.assertFalse(receipt["checks"]["model_catalog"])
                self.assertIn("absent", receipt["facts"]["model_detail"])
                self.assertFalse((self.home / "inference-started").exists())

    def test_missing_62_models_refuse_start_before_inference(self):
        for index, family in enumerate(("astra62", "sol62"), 1):
            profile = f"{family}-investigate-v1"
            packet = b"review this fixture"
            # Leave time for the endpoint bootstrap and a cold app-server probe.
            result = subprocess.run(
                [str(self.endpoint), "start", "t" * 64, "demo",
                 f"task-{index:08d}-1234-4123-8123-123456789abc", "1",
                 sha256(packet).hexdigest(), "--read-only-base", self.base, profile],
                input=packet,
                env={**self.environment, "SSH_ORIGINAL_COMMAND": "start"},
                capture_output=True,
                timeout=90,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"absent from the local Codex catalog", result.stderr)
            self.assertFalse((self.home / "inference-started").exists())
