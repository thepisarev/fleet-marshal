"""Model display and deployment checks work without registering new families."""

import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .harness import PACKAGE_ROOT


class DynamicLabelTests(unittest.TestCase):
    def test_labels_from_task_and_preflight(self):
        views = runpy.run_path(str(PACKAGE_ROOT / "telegram-owner/fleet_marshal_telegram_owner/views.py"))
        with patch.dict(os.environ, {"BOT_LANG": "en", "AI_LINK_DYNAMIC_MODELS": "1"}):
            for model, label in (
                ("gpt-6.10-nova", "Nova 6.10"),
                ("gpt-7.1-astra", "Astra 7.1"),
                ("nova-preview", "nova-preview"),
                ("gpt-6.10-nova\nspoof", "Codex"),
                (None, "Codex"),
            ):
                for fields in ({"model": model}, {"target_preflight": {"receipt": {"model": model}}}):
                    with self.subTest(fields=fields):
                        task = {"target": "codex@mac-node", **fields}
                        self.assertEqual(views["executor_label"](task), f"{label} on mac-node")

    def test_legacy_labels_without_rollout(self):
        views = runpy.run_path(str(PACKAGE_ROOT / "telegram-owner/fleet_marshal_telegram_owner/views.py"))
        with patch.dict(os.environ, {"BOT_LANG": "en"}):
            os.environ.pop("AI_LINK_DYNAMIC_MODELS", None)
            for model, label in (
                ("gpt-5.3-codex-spark", "Codex"), ("gpt-5.6-terra", "Terra"),
                ("gpt-5.6-luna", "Luna"), ("gpt-8-nova", "Codex"), ("unknown", "Codex"),
            ):
                for fields in ({"model": model}, {"target_preflight": {"receipt": {"model": model}}}):
                    task = {"target": "codex@mac-node", **fields}
                    self.assertEqual(views["executor_label"](task), f"{label} on mac-node")

    def test_endpoint_checks_generic_contract_and_legacy_pins(self):
        verifier = runpy.run_path(str(PACKAGE_ROOT / "install/verify-endpoints.py"))
        check = verifier["verify_codex_spark_contract"]
        endpoint = PACKAGE_ROOT.parent / "codex-worker/ai-link-codex-task"
        original = endpoint.read_text()
        self.assertEqual(check(endpoint), [])
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / endpoint.name
            for old, expected in (
                ("codex_models", "codex_models"),
                ("codex-apply-v1", "codex-apply-v1"),
                ("gpt-6.1-terra", "terra61-investigate-v1"),
            ):
                with self.subTest(old=old):
                    candidate.write_text(original.replace(old, "unavailable"))
                    self.assertIn(expected, "\n".join(check(candidate)))
