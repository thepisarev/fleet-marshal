"""The Pro endpoint requires Astra 6.3 in the active executable's catalog."""
import json
import subprocess
from hashlib import sha256

from . import test_astra62


MODEL = "gpt-6.3-astra"
OLDER_MODELS = ["gpt-6.2-astra", "gpt-6-astra"]
PROFILES = (
    ("astra63-investigate-v1", "review", "astra_investigate"),
    ("astra63-apply-v1", "implement", "astra_apply"),
)


class Astra63EndpointTests(test_astra62.LiveCatalogEndpoint):
    def test_active_catalog_enables_both_astra_profiles(self):
        (self.home / "live-models.json").write_text(json.dumps([MODEL, *OLDER_MODELS]))
        for profile, mode, feature in PROFILES:
            with self.subTest(profile=profile):
                result, receipt = self.preflight(profile, mode=mode, catalog=OLDER_MODELS)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(receipt["ok"], receipt)
                self.assertTrue(receipt["checks"]["model_catalog"])
                self.assertEqual(receipt["execution_profile"], profile)
                self.assertEqual(receipt["model"], MODEL)
                self.assertEqual(receipt["features"][feature], 1)
        self.assertFalse((self.home / "inference-started").exists())

    def test_older_catalog_refuses_read_and_write_before_start(self):
        (self.home / "live-models.json").write_text(json.dumps(OLDER_MODELS))
        packet = b"Review or update this fixture."
        for index, (profile, mode, _) in enumerate(PROFILES, 1):
            with self.subTest(profile=profile):
                result, receipt = self.preflight(profile, mode=mode, catalog=[MODEL, *OLDER_MODELS])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(receipt["ok"])
                self.assertFalse(receipt["checks"]["model_catalog"])
                self.assertIn("absent from the local catalog", receipt["facts"]["model_detail"])

                tail = ["--write", profile] if mode == "implement" else ["--read-only-base", self.base, profile]
                start = subprocess.run(
                    [str(self.endpoint), "start", "t" * 64, "demo",
                     f"task-{index:08d}-1234-4123-8123-123456789abc", "1",
                     sha256(packet).hexdigest(), *tail],
                    input=packet,
                    env={**self.environment, "SSH_ORIGINAL_COMMAND": "start"},
                    capture_output=True,
                    timeout=90,
                )
                self.assertEqual(start.returncode, 69, (start.stdout, start.stderr))
                self.assertIn(b"absent from the local Codex catalog", start.stderr)
                self.assertFalse((self.home / "inference-started").exists())
